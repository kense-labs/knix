import domain.execution.address_space;

namespace knix_execution;

let MAP_PAGES: i32 = 0;
let PROTECT_PAGES: i32 = 1;
let UNMAP_PAGES: i32 = 2;

struct RuntimeRegion {
    pages: PageRange = PageRange {},
    permissions: u32 = 0,
    sparse_ro: bool = false,
    virtual_len: u64 = 0,
    private_anon: bool = false,
}

// Metadata only. The page budget remains independent of fragmentation.
let MAX_ARENA_REGIONS: i64 = 512;

struct PageArena {
    regions: RuntimeRegion[..MAX_ARENA_REGIONS] = [],
}

struct SharedRange {
    pages: PageRange = PageRange {},
    lease: u64 = 0,
    first: u64 = 0,
    read_only: bool = false,
}

struct SharedRanges {
    entries: SharedRange[..256] = [],
}

fn retain_shared_ranges(current: const SharedRanges&, removed: PageRange, next: SharedRanges&) -> bool {
    for binding in current.entries {
        let pages = binding.pages;
        if !overlaps(pages, removed) {
            if next.entries.len == 256 { return false; }
            next.entries.push(binding);
            continue;
        }
        if pages.start < removed.start {
            if next.entries.len == 256 { return false; }
            next.entries.push(SharedRange { PageRange { pages.start, removed.start }, binding.lease, binding.first, binding.read_only });
        }
        if pages.limit > removed.limit {
            if next.entries.len == 256 { return false; }
            let first = binding.first + (removed.limit - pages.start) / PAGE_SIZE;
            next.entries.push(SharedRange { PageRange { removed.limit, pages.limit }, binding.lease, first, binding.read_only });
        }
    }
    return true;
}

struct GuestMemory {
    image: LoadPlan = LoadPlan {},
    arena: PageArena = PageArena {},
    readonly_image: PageRange[..64] = [],
    file_holes: PageArena = PageArena {},
    shared_ranges: SharedRanges = SharedRanges {},
    workspace_epoch: u64 = 0,
    stack_base: u64 = STACK_BASE,
    arena_limit: u64 = DEFAULT_ARENA_BYTES,
    va_limit: u64 = MAX_ARENA_BYTES,
    brk_base: u64 = 0,
    brk_current: u64 = 0,
    brk_mapped_end: u64 = 0,
}

fn arena_end(memory: const GuestMemory&) -> u64 {
    let lim = if memory.va_limit > 0 && memory.va_limit <= MAX_VA_ARENA_BYTES {
        memory.va_limit
    } else {
        MAX_ARENA_BYTES
    };
    return ARENA_START + lim;
}

fn committed_arena_bytes(arena: const PageArena&) -> u64 {
    var total: u64 = 0;
    for region in arena.regions {
        if region.permissions != 0 && !region.sparse_ro { total += region.pages.limit - region.pages.start; }
    }
    return total;
}

fn arena_mapped_bytes(arena: const PageArena&) -> u64 {
    var total: u64 = 0;
    for region in arena.regions { total += region.pages.limit - region.pages.start; }
    return total;
}

fn total_mapped_bytes(memory: const GuestMemory&) -> u64 {
    return memory.image.mapped_bytes + (STACK_TOP - memory.stack_base) + arena_mapped_bytes(memory.arena);
}

fn default_brk_base(memory: const GuestMemory&) -> u64 {
    let bytes = arena_end(memory) - ARENA_START;
    let half = ((bytes / 2) & ~(PAGE_SIZE - 1));
    return ARENA_START + (if half >= PAGE_SIZE { half } else { 0 });
}

fn accessible(memory: const GuestMemory&, address: GuestAddress, permissions: u32) -> u64 {
    if address.value >= ARENA_START && address.value < arena_end(memory) {
        let available = arena_access(memory.arena, address.value, permissions);
        if available == 0 || memory.file_holes.regions.len == 0 { return available; }
        let i = region_at_or_after(memory.file_holes, address.value);
        if i < memory.file_holes.regions.len {
            let start = memory.file_holes.regions[i].pages.start;
            if start <= address.value { return 0; }
            return min(available, start - address.value);
        }
        return available;
    }
    var length = contiguous_access(memory.image, address, permissions, memory.stack_base);
    if (permissions & CAN_WRITE) != 0 {
        for range in memory.readonly_image {
            if address.value >= range.limit { continue; }
            if address.value >= range.start { return 0; }
            let available = range.start - address.value;
            if available < length { length = available; }
        }
    }
    return length;
}

fn file_page_missing(memory: const GuestMemory&, address: u64, permissions: u32) -> bool {
    return arena_access(memory.arena, address, permissions) != 0 && arena_access(memory.file_holes, address, 0) != 0;
}

fn seal_image(memory: GuestMemory&, address: u64, length: u64) -> PageRange {
    if address % PAGE_SIZE != 0 || length == 0 || length > MAX_MAPPED_BYTES ||
       !within(GuestAddress { address }, length, PAGE_SIZE * 16, USER_END) { return PageRange {}; }
    var target = page_range(GuestAddress { address }, length);
    var eligible = false;
    for segment in memory.image.segments {
        let range = page_range(segment.address, segment.memory_size);
        if segment.permissions == (CAN_READ | CAN_WRITE) &&
           range.start >> 32 == (range.limit - 1) >> 32 &&
           target.start >= range.start && target.limit <= range.limit {
            eligible = true;
            break;
        }
    }
    if !eligible { return PageRange {}; }

    let requested = target;
    var merged: PageRange[..64] = [];
    var inserted = false;
    for existing in memory.readonly_image {
        if existing.limit < target.start || inserted {
            if merged.len == 64 { return PageRange {}; }
            merged.push(existing);
        } else if target.limit < existing.start {
            if merged.len >= 63 { return PageRange {}; }
            merged.push(target);
            merged.push(existing);
            inserted = true;
        } else {
            if existing.start < target.start { target.start = existing.start; }
            if existing.limit > target.limit { target.limit = existing.limit; }
        }
    }
    if !inserted {
        if merged.len == 64 { return PageRange {}; }
        merged.push(target);
    }
    memory.readonly_image = merged;
    return requested;
}

// append_region maintains sorted, disjoint half-open intervals. Locate
// the first interval that contains address or starts beyond a gap.
fn region_at_or_after(arena: const PageArena&, address: u64) -> i64 {
    var low: i64 = 0;
    var high = arena.regions.len;
    while low < high {
        let mid = low + (high - low) / 2;
        if arena.regions[mid].pages.limit <= address { low = mid + 1; }
        else { high = mid; }
    }
    return low;
}

fn page_permissions(arena: const PageArena&, address: u64) -> u32 {
    let i = region_at_or_after(arena, address);
    if i == arena.regions.len || address < arena.regions[i].pages.start { return 0; }
    return arena.regions[i].permissions;
}

fn arena_access(arena: const PageArena&, address: u64, permissions: u32) -> u64 {
    var limit = address;
    for i in region_at_or_after(arena, address)..arena.regions.len {
        let region = arena.regions[i];
        if region.pages.start > limit || (region.permissions & permissions) != permissions { break; }
        limit = region.pages.limit;
    }
    return limit - address;
}

// Keep the backing provenance through splits and protection changes. A
// neighbouring file, shared mapping, or heap must never inherit JIT access.
fn private_anonymous(arena: const PageArena&, range: PageRange) -> bool {
    if range.limit <= range.start { return false; }
    var cursor = range.start;
    for i in region_at_or_after(arena, cursor)..arena.regions.len {
        let region = arena.regions[i];
        if region.pages.start > cursor || !region.private_anon { return false; }
        if region.pages.limit >= range.limit { return true; }
        cursor = region.pages.limit;
    }
    return false;
}

fn arena_range(address: u64, length: u64, limit: u64 = ARENA_END) -> PageRange {
    let bound = if limit > VA_ARENA_END { VA_ARENA_END } else { limit };
    if address < ARENA_START || address >= bound || address % PAGE_SIZE != 0 ||
       length == 0 || length > bound - address {
        return PageRange {};
    }
    return page_range(GuestAddress { address }, length);
}

fn free_range(arena: const PageArena&, range: PageRange) -> bool {
    for region in arena.regions {
        if overlaps(region.pages, range) { return false; }
    }
    return true;
}

fn inside_arena(range: PageRange, limit: u64 = ARENA_END) -> bool {
    let bound = if limit > VA_ARENA_END { VA_ARENA_END } else { limit };
    return range.start >= ARENA_START && range.start < range.limit && range.limit <= bound &&
           range.start % PAGE_SIZE == 0 && range.limit % PAGE_SIZE == 0;
}

fn next_range(arena: const PageArena&, hint: u64, length: u64, limit: u64 = ARENA_END) -> PageRange {
    let bound = if limit > VA_ARENA_END { VA_ARENA_END } else { limit };
    let hinted = arena_range(hint & ~(PAGE_SIZE - 1), length, bound);
    if hinted.limit != 0 && free_range(arena, hinted) { return hinted; }

    if length == 0 || length > bound - ARENA_START { return PageRange {}; }
    let count = (length + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    var cursor = ARENA_START;
    for region in arena.regions {
        if count <= region.pages.start - cursor { return PageRange { cursor, cursor + count }; }
        cursor = region.pages.limit;
    }
    return arena_range(cursor, count, bound);
}

fn virtual_region_len(arena: const PageArena&, start: u64, req_len: u64) -> u64 {
    for region in arena.regions {
        if region.pages.start == start && region.virtual_len > 0 && req_len <= region.virtual_len {
            return region.pages.limit - region.pages.start;
        }
    }
    return 0;
}

fn append_region(arena: PageArena&, range: PageRange, permissions: u32, sparse_ro: bool = false, virtual_len: u64 = 0, private_anon: bool = false) -> bool {
    if range.start == range.limit { return true; }
    if arena.regions.len > 0 {
        let i = arena.regions.len - 1;
        let previous = arena.regions[i];
        if previous.pages.limit > range.start { return false; }
        if previous.pages.limit == range.start && previous.permissions == permissions &&
           previous.sparse_ro == sparse_ro && previous.private_anon == private_anon && previous.virtual_len == 0 && virtual_len == 0 {
            arena.regions[i].pages.limit = range.limit;
            return true;
        }
    }
    if arena.regions.len == MAX_ARENA_REGIONS { return false; }
    arena.regions.push(RuntimeRegion { range, permissions, sparse_ro, virtual_len, private_anon });
    return true;
}

fn with_mapping(current: const PageArena&, range: PageRange, permissions: u32, result: PageArena&, limit: u64 = ARENA_END, sparse_ro: bool = false, virtual_len: u64 = 0, private_anon: bool = false) -> bool {
    if !inside_arena(range, limit) || !valid_permissions(permissions) { return false; }
    var inserted = false;
    for region in current.regions {
        if !inserted && range.limit <= region.pages.start {
            if !append_region(result, range, permissions, sparse_ro, virtual_len, private_anon) { return false; }
            inserted = true;
        }
        if !append_region(result, region.pages, region.permissions, region.sparse_ro, region.virtual_len, region.private_anon) { return false; }
    }
    return inserted || append_region(result, range, permissions, sparse_ro, virtual_len, private_anon);
}

fn with_page_change(current: const PageArena&, replaced: PageRange, permissions: u32,
                    release: bool, result: PageArena&, limit: u64 = ARENA_END) -> bool {
    if !inside_arena(replaced, limit) || !valid_permissions(permissions) { return false; }
    for region in current.regions {
        let old = region.pages;
        if !overlaps(old, replaced) {
            if !append_region(result, old, region.permissions, region.sparse_ro, region.virtual_len, region.private_anon) { return false; }
            continue;
        }
        var start = old.start;
        var lim = old.limit;
        if old.start < replaced.start { start = replaced.start; }
        if old.limit > replaced.limit { lim = replaced.limit; }
        let keep_sparse = region.sparse_ro && (permissions & (CAN_WRITE | CAN_EXEC)) == 0;
        if !append_region(result, PageRange { old.start, start }, region.permissions, region.sparse_ro, 0, region.private_anon) ||
           (!release && !append_region(result, PageRange { start, lim }, permissions, keep_sparse, 0, region.private_anon)) ||
           !append_region(result, PageRange { lim, old.limit }, region.permissions, region.sparse_ro, 0, region.private_anon) { return false; }
    }
    return true;
}
