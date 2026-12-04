import slice_pool;
import application.windows_exec;
import application.windows_space;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.process_group;
import platform.windows_gate;
import shim.x86_64.code_map;

namespace knix_windows_address_spaces;

let MAX_PARKED_BYTES: u64 = 384 * 1024 * 1024;

struct CodeBytes {
    start: i64 = 0,
    size: i64 = 0,
}

struct AddressSpace {
    memory: knix_execution::GuestMemory = knix_execution::GuestMemory {},
    pages: knix_windows_space::Snapshot = knix_windows_space::Snapshot {},
    regions: knix_x64_code::Region[..32] = [],
    original: CodeBytes = CodeBytes {},
    prepared: CodeBytes = CodeBytes {},
    marks: CodeBytes = CodeBytes {},
    time_slicing: bool = false,
}

struct Spaces {
    entries: AddressSpace[knix_execution::PROCESS_LIMIT] = [AddressSpace {}; knix_execution::PROCESS_LIMIT],
    active: i64 = 0,
    parked_bytes: u64 = 0,
}

fn discard(spaces: Spaces&) {
    for i in spaces.entries.len { knix_windows_space::discard(spaces.entries[i].pages); }
}

fn save_bytes(pool: slice_pool<u8>&, bytes: u8[:]) -> CodeBytes {
    let stored = pool.alloc_copy(bytes);
    return CodeBytes { pool.items.range_index(stored), stored.len };
}

fn restore_bytes(pool: slice_pool<u8>&, stored: CodeBytes&, bytes: u8[>..]&) {
    let content = pool.items[stored.start..stored.start + stored.size];
    bytes.clear();
    bytes.append(content);
    pool.free_slice(content);
    stored = CodeBytes {};
}

fn save_code(space: AddressSpace&, code: knix_x64_code::CodeMap&, pool: slice_pool<u8>&) {
    space.regions = code.regions;
    space.original = save_bytes(pool, code.original[..]);
    space.prepared = save_bytes(pool, code.prepared[..]);
    space.marks = save_bytes(pool, code.marks[..]);
    space.time_slicing = code.time_slicing;
}

fn restore_code(space: AddressSpace&, code: knix_x64_code::CodeMap&, pool: slice_pool<u8>&) {
    code.regions = space.regions;
    restore_bytes(pool, space.original, code.original);
    restore_bytes(pool, space.prepared, code.prepared);
    restore_bytes(pool, space.marks, code.marks);
    code.time_slicing = space.time_slicing;
}

fn arm_gate(gate: const knix_windows_gate::Gate&, memory: const knix_execution::GuestMemory&) -> bool {
    var ranges: u64[..66] = [];
    for segment in memory.image.segments {
        if (segment.permissions & knix_execution::CAN_EXEC) != 0 {
            ranges.push(segment.address.value);
            ranges.push(segment.address.value + segment.file_size);
        }
    }
    ranges.push(knix_execution::ARENA_START);
    ranges.push(knix_execution::ARENA_END);
    return knix_windows_gate::set_ranges(gate, ranges[..]);
}

fn copy_space(spaces: Spaces&, target: i64, mappings: const knix_windows_space::Mappings&,
              code: knix_x64_code::CodeMap&, pool: slice_pool<u8>&) -> bool, bool {
    let space: AddressSpace& = spaces.entries[target];
    let available = MAX_PARKED_BYTES - spaces.parked_bytes;
    let reserve = knix_windows_space::MAX_COMMITTED_BYTES;
    let budget = if available > reserve { available - reserve } else { 0 };
    let captured, consistent = knix_windows_space::capture(mappings, space.pages, budget);
    if !captured { return false, consistent; }
    spaces.parked_bytes += space.pages.size;
    space.memory = spaces.entries[spaces.active].memory;
    save_code(space, code, pool);
    return true, true;
}

fn switch_space(spaces: Spaces&, target: i64, keep_current: bool, mappings: knix_windows_space::Mappings&,
                code: knix_x64_code::CodeMap&, pool: slice_pool<u8>&, gate: const knix_windows_gate::Gate&) -> bool {
    if target == spaces.active { return true; }
    let old: AddressSpace& = spaces.entries[spaces.active];
    if keep_current {
        let captured, consistent = knix_windows_space::capture(mappings, old.pages, MAX_PARKED_BYTES - spaces.parked_bytes);
        if !captured || !consistent { return false; }
        spaces.parked_bytes += old.pages.size;
        save_code(old, code, pool);
    }
    let next: AddressSpace& = spaces.entries[target];
    if !knix_windows_space::release(mappings) || !knix_windows_space::restore(mappings, next.pages) { return false; }
    spaces.parked_bytes -= next.pages.size;
    knix_windows_space::discard(next.pages);
    restore_code(next, code, pool);
    spaces.active = target;
    return arm_gate(gate, next.memory);
}

fn replace_space(spaces: Spaces&, target: i64, mappings: knix_windows_space::Mappings&,
                 executable: const knix_windows_exec::Executable&, prepared: const knix_x64_code::CodeMap&,
                 code: knix_x64_code::CodeMap&, pool: slice_pool<u8>&) -> knix_windows_space::ReplaceResult {
    if target == spaces.active {
        let replacement = knix_windows_space::replace(mappings, executable, prepared);
        if replacement != .Replaced { return replacement; }
    } else {
        let old: AddressSpace& = spaces.entries[spaces.active];
        let replacement = knix_windows_space::exchange(mappings, executable, prepared, old.pages,
                                                       MAX_PARKED_BYTES - spaces.parked_bytes);
        if replacement != .Replaced { return replacement; }
        spaces.parked_bytes += old.pages.size;
        save_code(old, code, pool);
    }
    spaces.active = target;
    spaces.entries[target].memory = knix_execution::GuestMemory { image: executable.program.plan };
    knix_x64_code::replace(code, knix_execution::PageRange { 0, knix_execution::USER_END }, prepared);
    code.time_slicing = prepared.time_slicing;
    return .Replaced;
}
