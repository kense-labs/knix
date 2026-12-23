import slice_pool;
import application.windows_exec;
import application.windows_space;
import application.windows_pages;
import application.windows_shared_memory;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.process_group;
import platform.windows_api;
import platform.windows_gate;
import shim.x86_64.code_map;

namespace knix_windows_address_spaces;
namespace shared = knix_windows_shared_memory;

let MAX_PARKED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

struct CodeBytes {
    start: i64 = 0,
    size: i64 = 0,
}

struct AddressSpace {
    memory: knix_execution::GuestMemory = knix_execution::GuestMemory {},
    pages: knix_windows_space::Snapshot = knix_windows_space::Snapshot {},
    regions: knix_x64_code::Region[..knix_x64_code::MAX_CODE_REGIONS] = [],
    original: CodeBytes = CodeBytes {},
    text_prefix: u64 = 0,
    marks: CodeBytes = CodeBytes {},
    time_slicing: bool = false,
}

struct Spaces {
    active: i64 = 0,
    // Private bytes only. Shared read-only images are charged once by plan_snapshot.
    parked_bytes: u64 = 0,
    images: knix_windows_space::ImagePool = knix_windows_space::ImagePool {},
    entries: AddressSpace[>..] = [],
}

fn ensure(spaces: Spaces&, index: i64) {
    while spaces.entries.len <= index { spaces.entries.push(AddressSpace {}); }
}

fn discard(spaces: Spaces&) {
    for i in spaces.entries.len { knix_windows_space::discard(spaces.entries[i].pages, spaces.images); }
}

fn save_bytes(pool: slice_pool<u8>&, bytes: u8[:]) -> CodeBytes {
    if bytes.len == 0 { return CodeBytes {}; }
    let stored = pool.alloc_copy(bytes);
    return CodeBytes { pool.items.range_index(stored), stored.len };
}

fn restore_bytes(pool: slice_pool<u8>&, stored: CodeBytes&, bytes: u8[>..]&) {
    if stored.size == 0 { return; }
    let content = pool.items[stored.start..stored.start + stored.size];
    bytes.append(content);
    pool.free_slice(content);
    stored = CodeBytes {};
}

// The main executable is indexed before the interpreter and shared objects.
// Borrow its text only while this space owns the identical immutable snapshot.
fn snapshot_prefix<Equal>(space: const AddressSpace&, original: const u8[:], equal: Equal) -> u64 {
    if space.regions.len == 0 { return 0; }
    let text = space.regions[0];
    if text.offset != 0 || text.size <= 0 || text.size > original.len { return 0; }
    for span in space.pages.spans {
        if span.immutable == 0 || text.address < span.address || (text.size as u64) > span.size { continue; }
        let offset = text.address - span.address;
        if offset > span.size - (text.size as u64) { continue; }
        let source = span.immutable + offset;
        if equal(source, original[..text.size]) { return source; }
    }
    return 0;
}

fn save_code_with<Equal>(space: AddressSpace&, code: knix_x64_code::CodeMap&, pool: slice_pool<u8>&, equal: Equal) {
    space.regions = code.regions;
    space.text_prefix = snapshot_prefix(space, code.original[..], equal);
    let skip = if space.text_prefix != 0 { space.regions[0].size } else { 0 };
    space.original = save_bytes(pool, code.original[skip..]);
    assert(code.prepared.len == 0);
    space.marks = save_bytes(pool, code.marks[..]);
    space.time_slicing = code.time_slicing;
}

fn save_code(space: AddressSpace&, code: knix_x64_code::CodeMap&, pool: slice_pool<u8>&) {
    let equal = fn(source: u64, bytes: const u8[:]) -> bool {
        return knix_win::compare_native_bytes(source, bytes[0], bytes.len as u64) == 0;
    };
    save_code_with(space, code, pool, equal);
}

fn restore_code_with<Read>(space: AddressSpace&, code: knix_x64_code::CodeMap&, pool: slice_pool<u8>&, read: Read) {
    code.regions = space.regions;
    code.original.clear();
    if space.text_prefix != 0 {
        code.original.resize(space.regions[0].size, 0);
        read(space.text_prefix, code.original[..]);
        space.text_prefix = 0;
    }
    restore_bytes(pool, space.original, code.original);
    code.prepared.clear();
    code.marks.clear();
    restore_bytes(pool, space.marks, code.marks);
    code.time_slicing = space.time_slicing;
    knix_x64_code::invalidate_decoded(code);
}

fn arm_gate(_gate: const knix_windows_gate::Gate&, _memory: const knix_execution::GuestMemory&) -> bool {
    return true;
}

fn copy_space(spaces: Spaces&, target: i64, mappings: const knix_windows_space::Mappings&,
              code: knix_x64_code::CodeMap&, pool: slice_pool<u8>&) -> bool, bool {
    ensure(spaces, target);
    let space: AddressSpace& = spaces.entries[target];
    let available = MAX_PARKED_BYTES - spaces.parked_bytes;
    // Reserve the active image plus its configured arena limit and stack.
    // Charging every process for the global maximum executable or arena would
    // reduce fork capacity (or exhaust MAX_PARKED_BYTES) even for a small shell.
    let active_mem: const knix_execution::GuestMemory& = spaces.entries[spaces.active].memory;
    let active_arena = if active_mem.arena_limit == 0 { knix_execution::DEFAULT_ARENA_BYTES } else { active_mem.arena_limit };
    let reserve = active_mem.image.mapped_bytes + active_arena + knix_execution::STACK_SIZE;
    let captured, consistent = knix_windows_space::capture(mappings, space.pages, spaces.images, available, reserve);
    if !captured { return false, consistent; }
    spaces.parked_bytes += space.pages.size;
    space.memory = spaces.entries[spaces.active].memory;
    save_code(space, code, pool);
    return true, true;
}

fn switch_space(spaces: Spaces&, target: i64, keep_current: bool, mappings: knix_windows_space::Mappings&,
                code: knix_x64_code::CodeMap&, pool: slice_pool<u8>&, gate: const knix_windows_gate::Gate&, backings: const shared::Backings&) -> bool {
    if target == spaces.active { return true; }
    let old: AddressSpace& = spaces.entries[spaces.active];
    if keep_current {
        let captured, consistent = knix_windows_space::capture(mappings, old.pages, spaces.images, MAX_PARKED_BYTES - spaces.parked_bytes);
        if !captured || !consistent { return false; }
        spaces.parked_bytes += old.pages.size;
        save_code(old, code, pool);
    }
    let next: AddressSpace& = spaces.entries[target];
    if !knix_windows_space::release(mappings) || !knix_windows_space::restore(mappings, next.pages) ||
       !knix_windows_pages::refresh_shared(next.memory, backings, true) { return false; }
    spaces.parked_bytes -= next.pages.size;
    let read = fn(source: u64, bytes: u8[:]) {
        knix_win::read_native_bytes(bytes[0], source, bytes.len as u64);
    };
    restore_code_with(next, code, pool, read);
    knix_windows_space::discard(next.pages, spaces.images);
    spaces.active = target;
    return arm_gate(gate, next.memory);
}

fn replace_space(spaces: Spaces&, target: i64, mappings: knix_windows_space::Mappings&,
                 executable: knix_windows_exec::Executable&, prepared: const knix_x64_code::CodeMap&,
                 code: knix_x64_code::CodeMap&, pool: slice_pool<u8>&, backings: const shared::Backings&) -> knix_windows_space::ReplaceResult {
    if target == spaces.active {
        let replacement = knix_windows_space::replace(mappings, executable, prepared);
        if replacement != .Replaced {
            if replacement == .Unavailable && !knix_windows_pages::refresh_shared(spaces.entries[spaces.active].memory, backings, true) {
                return .Inconsistent;
            }
            return replacement;
        }
    } else {
        let old: AddressSpace& = spaces.entries[spaces.active];
        let replacement = knix_windows_space::exchange(mappings, executable, prepared, old.pages, spaces.images,
                                                       MAX_PARKED_BYTES - spaces.parked_bytes);
        if replacement != .Replaced {
            if replacement == .Unavailable && !knix_windows_pages::refresh_shared(spaces.entries[spaces.active].memory, backings, true) {
                return .Inconsistent;
            }
            return replacement;
        }
        spaces.parked_bytes += old.pages.size;
        save_code(old, code, pool);
    }
    knix_windows_exec::discard_image(executable);
    let preserved_arena = spaces.entries[spaces.active].memory.arena_limit;
    ensure(spaces, target);
    spaces.active = target;
    spaces.entries[target].memory = knix_execution::GuestMemory {
        image: executable.program.plan, stack_base: executable.stack_base, arena_limit: preserved_arena,
    };
    knix_x64_code::replace(code, knix_execution::PageRange { 0, knix_execution::USER_END }, prepared);
    code.time_slicing = prepared.time_slicing;
    return .Replaced;
}

fn snapshot_byte(space: const AddressSpace&, backings: const shared::Backings&, address: u64) -> u64 {
    for binding in space.memory.shared_ranges.entries {
        if address < binding.pages.start || address >= binding.pages.limit { continue; }
        let index = shared::lease_index(backings, binding.lease);
        if index < 0 { return 0; }
        let lease = backings.leases[index];
        let displacement = address - binding.pages.start;
        let page = binding.first + displacement / knix_execution::PAGE_SIZE;
        let file_offset = lease.offset + page * knix_execution::PAGE_SIZE;
        if page >= lease.pages || !lease.writable ||
           file_offset >= shared::file_size(backings, lease) { return 0; }
        return shared::view_byte(backings, lease, page, displacement % knix_execution::PAGE_SIZE);
    }
    let offset = knix_windows_space::snapshot_offset(space.pages, address);
    return if offset >= 0 { space.pages.storage + (offset as u64) } else { 0 };
}

fn clear_parked_tid(space: const AddressSpace&, backings: const shared::Backings&, address: u64) -> bool {
    var locations: u64[4] = [0; 4];
    for i in locations.len {
        locations[i] = snapshot_byte(space, backings, address + (i as u64));
        if locations[i] == 0 { return false; }
    }
    let zero: u8 = 0;
    for location in locations { knix_win::copy_native_bytes(location, zero, 1); }
    return true;
}
