import domain.execution.address_space;
import shim.x86_64.user_mode;

namespace knix_x64_code;

let INTERIOR: u8 = 3;
let MAX_BLOCK_INSTRUCTIONS: i64 = 32;

struct Region {
    address: u64 = 0,
    offset: i64 = 0,
    size: i64 = 0,
    deferred: bool = false,
}

root struct CodeMap {
    regions: Region[..32] = [],
    original: u8[>..] = [],
    prepared: u8[>..] = [],
    marks: u8[>..] = [],
    decoded_slot: u32[>..] = [],
    decoded: knix_x64_user::Instruction[>..] = [],
    time_slicing: bool = false,
}

fn region_at(map: const CodeMap&, address: u64) -> Region {
    for region in map.regions {
        if address >= region.address && address - region.address < (region.size as u64) { return region; }
    }
    return Region {};
}

fn mark_at(map: const CodeMap&, address: u64) -> u8 {
    let region = region_at(map, address);
    if region.size == 0 { return 0; }
    return map.marks[region.offset + ((address - region.address) as i64)];
}

fn pending_at(map: const CodeMap&, address: u64) -> bool {
    let region = region_at(map, address);
    return region.deferred && map.marks[region.offset + ((address - region.address) as i64)] == 0;
}

fn permits_entry(map: const CodeMap&, address: u64) -> bool {
    let mark = mark_at(map, address);
    return mark == knix_x64_user::INSTRUCTION || mark == knix_x64_user::TRAP || pending_at(map, address);
}

fn reset(map: CodeMap&) {
    map.regions.clear();
    map.original.clear();
    map.prepared.clear();
    map.marks.clear();
    map.decoded_slot.clear();
    map.decoded.clear();
    map.time_slicing = false;
}

fn cache_trap(map: CodeMap&, offset: i64, insn: knix_x64_user::Instruction) {
    var cached = insn;
    cached.intercept = true;
    let existing = map.decoded_slot[offset];
    if existing != 0 {
        map.decoded[(existing as i64) - 1] = cached;
        return;
    }
    map.decoded.push(cached);
    map.decoded_slot[offset] = map.decoded.len as u32;
}

fn rebuild_decoded(map: CodeMap&) {
    map.decoded.clear();
    map.decoded_slot.clear();
    map.decoded_slot.resize(map.marks.len, 0);
    for region in map.regions {
        let end = region.offset + region.size;
        for offset in region.offset..end {
            if map.marks[offset] != knix_x64_user::TRAP { continue; }
            let insn = knix_x64_user::decode(map.original[offset..end]);
            cache_trap(map, offset, insn);
        }
    }
}

fn instruction_at(map: const CodeMap&, address: u64) -> knix_x64_user::Instruction {
    let region = region_at(map, address);
    if region.size == 0 { return knix_x64_user::Instruction {}; }
    let offset = region.offset + ((address - region.address) as i64);
    if map.marks[offset] != knix_x64_user::TRAP { return knix_x64_user::Instruction {}; }
    if offset < map.decoded_slot.len {
        let slot = map.decoded_slot[offset];
        if slot != 0 { return map.decoded[(slot as i64) - 1]; }
    }
    var instruction = knix_x64_user::decode(map.original[offset..region.offset + region.size]);
    instruction.intercept = true;
    return instruction;
}

fn index(map: CodeMap&, address: u64, code: const u8[:]) -> bool {
    if code.len == 0 || map.regions.len == knix_execution::MAX_SEGMENTS { return false; }
    let begin = map.marks.len;
    map.marks.resize(begin + code.len, 0);
    map.decoded_slot.resize(begin + code.len, 0);
    var offset: i64 = 0;
    var deferred = false;
    while offset < code.len {
        let insn = knix_x64_user::decode(code[offset..]);
        let next = offset + insn.length;
        // Linker padding after a block can decode as instructions across the next block's entry.
        let zero_padding = insn.length != 0 && !falls_through(insn.flow) && code.len - next >= 2 &&
                           code[next] == 0 && code[next + 1] == 0;
        if insn.length == 0 || zero_padding {
            // The worker can admit safe instructions when it reaches them.
            map.marks.resize(begin, 0);
            map.marks.resize(begin + code.len, 0);
            map.decoded_slot.resize(begin, 0);
            map.decoded_slot.resize(begin + code.len, 0);
            deferred = true;
            break;
        }
        let trap = insn.intercept || (map.time_slicing && backward_branch(insn));
        map.marks[begin + offset] = if trap { knix_x64_user::TRAP } else { knix_x64_user::INSTRUCTION };
        if trap { cache_trap(map, begin + offset, insn); }
        offset = next;
    }
    map.original.append(code);
    map.regions.push(Region { address, begin, code.len, deferred });
    return true;
}

fn falls_through(flow: knix_x64_user::Flow) -> bool {
    return flow != .Jump && flow != .IndirectJump && flow != .Return && flow != .Fault;
}

fn backward_branch(insn: knix_x64_user::Instruction) -> bool {
    return (insn.flow == .Branch || insn.flow == .Jump) && insn.displacement <= -insn.length;
}

fn seal(map: CodeMap&) -> bool {
    for region in map.regions {
        if region.deferred { continue; }
        let end = region.offset + region.size;
        var offset = region.offset;
        while offset < end {
            let insn = knix_x64_user::decode(map.original[offset..end]);
            let next = region.address + ((offset - region.offset + insn.length) as u64);
            if insn.flow == .Jump || insn.flow == .Branch || insn.flow == .Call {
                if mark_at(map, next + (insn.displacement as! u64)) == 0 { return false; }
            }
            if offset + insn.length == end && falls_through(insn.flow) && mark_at(map, next) == 0 { return false; }
            offset += insn.length;
        }
    }
    map.prepared.clear();
    map.prepared.append(map.original[..]);
    for region in map.regions {
        if region.deferred {
            for i in region.size { map.prepared[region.offset + i] = 0xcc; }
            continue;
        }
        let end = region.offset + region.size;
        var offset = region.offset;
        while offset < end {
            let insn = knix_x64_user::decode(map.original[offset..end]);
            if map.marks[offset] == knix_x64_user::TRAP {
                patch_trap(map.prepared[..], offset, insn.length);
            }
            offset += insn.length;
        }
    }
    return true;
}

fn patch_trap(bytes: u8[:], start: i64, length: i64) {
    if length == 1 { bytes[start] = 0xcc; }
    else {
        bytes[start] = 0x0f;
        bytes[start + 1] = 0x0b;
    }
}

fn trap_backward_branches(map: CodeMap&, region: Region) -> bool {
    let end = region.offset + region.size;
    var changed = false;
    for offset in region.offset..end {
        if map.marks[offset] != knix_x64_user::INSTRUCTION { continue; }
        let insn = knix_x64_user::decode(map.original[offset..end]);
        if !backward_branch(insn) { continue; }
        map.marks[offset] = knix_x64_user::TRAP;
        cache_trap(map, offset, insn);
        patch_trap(map.prepared[..], offset, insn.length);
        changed = true;
    }
    return changed;
}

fn verified_local_target(map: const CodeMap&, region: Region, next: i64, displacement: i64) -> bool {
    let target = next + displacement;
    if target < region.offset || target >= region.offset + region.size { return false; }
    let mark = map.marks[target];
    return mark == knix_x64_user::INSTRUCTION || mark == knix_x64_user::TRAP;
}

// Both destinations must stay valid for the lifetime of this code region.
fn restore_direct_branch(map: CodeMap&, address: u64, insn: knix_x64_user::Instruction) -> bool {
    if insn.flow != .Branch && insn.flow != .Jump { return false; }
    if map.time_slicing && backward_branch(insn) { return false; }
    let region = region_at(map, address);
    if !region.deferred { return false; }
    let start = region.offset + ((address - region.address) as i64);
    let next = start + insn.length;
    if !verified_local_target(map, region, next, insn.displacement) ||
       (insn.flow == .Branch && !verified_local_target(map, region, next, 0)) { return false; }

    for i in start..next { map.prepared[i] = map.original[i]; }
    map.marks[start] = knix_x64_user::INSTRUCTION;
    return true;
}

fn prepare_block(map: CodeMap&, address: u64) -> i64 {
    let region = region_at(map, address);
    if !region.deferred { return 0; }
    let begin = region.offset + ((address - region.address) as i64);
    let end = region.offset + region.size;
    var offset = begin;
    for i in MAX_BLOCK_INSTRUCTIONS {
        if offset == end || map.marks[offset] != 0 { break; }
        let insn = knix_x64_user::decode(map.original[offset..end]);
        if insn.length == 0 || offset + insn.length > end { break; }
        if offset + insn.length == end && falls_through(insn.flow) &&
           !permits_entry(map, region.address + (region.size as u64)) { break; }
        for j in insn.length {
            if map.marks[offset + j] != 0 { return offset - begin; }
        }
        // A validated target in the same segment stays valid until the whole segment is removed.
        let direct = insn.flow == .Branch || insn.flow == .Jump;
        let trap = insn.intercept || (map.time_slicing && backward_branch(insn)) ||
                   (direct && !verified_local_target(map, region, offset + insn.length, insn.displacement));
        for j in insn.length {
            map.marks[offset + j] = INTERIOR;
            map.prepared[offset + j] = map.original[offset + j];
        }
        map.marks[offset] = if trap { knix_x64_user::TRAP } else { knix_x64_user::INSTRUCTION };
        if trap {
            cache_trap(map, offset, insn);
            patch_trap(map.prepared[..], offset, insn.length);
        }
        offset += insn.length;
        if !falls_through(insn.flow) { break; }
    }
    return offset - begin;
}

fn original_window(map: const CodeMap&, address: u64, length: u64) -> const u8[:], u64 {
    var available = length;
    for region in map.regions {
        if address >= region.address {
            let offset = address - region.address;
            if offset >= (region.size as u64) { continue; }
            let size = if length < (region.size as u64) - offset { length } else { (region.size as u64) - offset };
            let start = region.offset + (offset as i64);
            return map.original[start..start + (size as i64)], size;
        }
        if region.address - address < available { available = region.address - address; }
    }
    return map.original[..0], available;
}

fn count_after_removal(map: const CodeMap&, pages: knix_execution::PageRange) -> i64 {
    var count: i64 = 0;
    for region in map.regions {
        let end = region.address + (region.size as u64);
        if region.address >= pages.limit || end <= pages.start { count += 1; }
        else if region.address < pages.start || end > pages.limit { return -1; }
    }
    return count;
}

// The caller holds the guest stopped and has checked for partial removal.
fn replace(map: CodeMap&, pages: knix_execution::PageRange, addition: const CodeMap&) {
    var retained: Region[..32] = [];
    var offset: i64 = 0;
    for region in map.regions {
        if region.address >= pages.start && region.address < pages.limit { continue; }
        if offset != region.offset {
            for i in region.size {
                map.original[offset + i] = map.original[region.offset + i];
                map.prepared[offset + i] = map.prepared[region.offset + i];
                map.marks[offset + i] = map.marks[region.offset + i];
            }
        }
        retained.push(Region { region.address, offset, region.size, region.deferred });
        offset += region.size;
    }
    map.original.resize(offset, 0);
    map.prepared.resize(offset, 0);
    map.marks.resize(offset, 0);
    map.original.append(addition.original[..]);
    map.prepared.append(addition.prepared[..]);
    map.marks.append(addition.marks[..]);
    for region in addition.regions { retained.push(Region { region.address, offset + region.offset, region.size, region.deferred }); }
    map.regions = retained;
    rebuild_decoded(map);
}
