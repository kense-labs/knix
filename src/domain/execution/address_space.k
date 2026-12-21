namespace knix_execution;

let PAGE_SIZE: u64 = 4096;
let USER_END: u64 = 0x800000000000;
let MAX_SEGMENTS: i64 = 32;
let MAX_MAPPED_BYTES: u64 = 512 * 1024 * 1024;
let MAX_IMAGE_BYTES: i64 = 256 * 1024 * 1024;
let STACK_TOP: u64 = 0x700000000000;
let STACK_SIZE: u64 = 1024 * 1024;
let STACK_BASE: u64 = STACK_TOP - STACK_SIZE;
let ARENA_START: u64 = 0x500000000000;
let DEFAULT_ARENA_BYTES: u64 = 256 * 1024 * 1024;
let MAX_ARENA_BYTES: u64 = 2047 * 1024 * 1024;
let ARENA_END: u64 = ARENA_START + MAX_ARENA_BYTES;
let MAX_VA_ARENA_BYTES: u64 = 64 * 1024 * 1024 * 1024;
let VA_ARENA_END: u64 = ARENA_START + MAX_VA_ARENA_BYTES;

let CAN_READ: u32 = 4;
let CAN_WRITE: u32 = 2;
let CAN_EXEC: u32 = 1;

struct GuestAddress {
    value: u64 = 0,
}

struct PageRange {
    start: u64 = 0,
    limit: u64 = 0,
}

struct LoadSegment {
    address: GuestAddress = GuestAddress {},
    memory_size: u64 = 0,
    file_offset: u64 = 0,
    file_size: u64 = 0,
    permissions: u32 = 0,
}

struct LoadPlan {
    segments: LoadSegment[..32] = [],
    entry: GuestAddress = GuestAddress {},
    mapped_bytes: u64 = 0,
    program_headers: GuestAddress = GuestAddress {},
    header_count: u64 = 0,
    interpreter_base: u64 = 0,
    vdso_base: u64 = 0,
}

fn within(address: GuestAddress, size: u64, start: u64, limit: u64) -> bool {
    return address.value >= start && address.value <= limit && size <= limit - address.value;
}

fn page_range(address: GuestAddress, size: u64) -> PageRange {
    let last = address.value + size;
    return PageRange {
        address.value & ~(PAGE_SIZE - 1),
        (last + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
    };
}

fn overlaps(a: PageRange, b: PageRange) -> bool {
    return a.start < b.limit && b.start < a.limit;
}

fn valid_permissions(value: u32) -> bool {
    return value <= (CAN_READ | CAN_WRITE | CAN_EXEC) &&
           (value & (CAN_WRITE | CAN_EXEC)) != (CAN_WRITE | CAN_EXEC);
}

fn add_segment(plan: LoadPlan&, segment: LoadSegment, mapped_limit: u64 = MAX_MAPPED_BYTES) -> bool {
    if plan.segments.len == MAX_SEGMENTS || segment.memory_size == 0 ||
       !valid_permissions(segment.permissions) ||
       !within(segment.address, segment.memory_size, PAGE_SIZE * 16, USER_END) {
        return false;
    }
    let range = page_range(segment.address, segment.memory_size);
    let mapped_size = range.limit - range.start;
    if plan.mapped_bytes > mapped_limit || mapped_size > mapped_limit - plan.mapped_bytes ||
       overlaps(range, PageRange { ARENA_START, ARENA_END }) ||
       overlaps(range, PageRange { STACK_BASE - PAGE_SIZE, STACK_TOP }) {
        return false;
    }
    for current in plan.segments {
        if overlaps(range, page_range(current.address, current.memory_size)) { return false; }
    }
    plan.segments.push(segment);
    plan.mapped_bytes += mapped_size;
    return true;
}

fn permits(plan: const LoadPlan&, address: GuestAddress, size: u64, permission: u32) -> bool {
    return size <= contiguous_access(plan, address, permission);
}

fn contiguous_access(plan: const LoadPlan&, address: GuestAddress, permission: u32, stack_base: u64 = STACK_BASE) -> u64 {
    var limit = address.value;
    while limit < USER_END {
        var next = limit;
        for segment in plan.segments {
            let range = page_range(segment.address, segment.memory_size);
            if (segment.permissions & permission) == permission &&
               limit >= range.start && limit < range.limit {
                next = range.limit;
                break;
            }
        }
        if (permission & CAN_EXEC) == 0 && limit >= stack_base && limit < STACK_TOP {
            next = STACK_TOP;
        }
        if limit == next { break; }
        limit = next;
    }
    return limit - address.value;
}

fn contains_entry(plan: const LoadPlan&) -> bool {
    for segment in plan.segments {
        let start = segment.address.value;
        if (segment.permissions & CAN_EXEC) != 0 &&
           within(plan.entry, 1, start, start + segment.memory_size) { return true; }
    }
    return false;
}
