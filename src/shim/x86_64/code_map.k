import domain.execution.address_space;
import shim.x86_64.user_mode;

namespace knix_x64_code;

struct Region {
    address: u64 = 0,
    offset: i64 = 0,
    size: i64 = 0,
}

root struct CodeMap {
    regions: Region[..32] = [],
    original: u8[>..] = [],
    prepared: u8[>..] = [],
    marks: u8[>..] = [],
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

fn instruction_at(map: const CodeMap&, address: u64) -> knix_x64_user::Instruction {
    let region = region_at(map, address);
    if region.size == 0 { return knix_x64_user::Instruction {}; }
    let offset = region.offset + ((address - region.address) as i64);
    if map.marks[offset] != knix_x64_user::TRAP { return knix_x64_user::Instruction {}; }
    return knix_x64_user::decode(map.original[offset..region.offset + region.size]);
}

fn index(map: CodeMap&, address: u64, code: const u8[:]) -> bool {
    if code.len == 0 || map.regions.len == knix_execution::MAX_SEGMENTS { return false; }
    let begin = map.marks.len;
    map.marks.resize(begin + code.len, 0);
    var offset: i64 = 0;
    while offset < code.len {
        let insn = knix_x64_user::decode(code[offset..]);
        if insn.length == 0 {
            map.marks.resize(begin, 0);
            return false;
        }
        map.marks[begin + offset] = if insn.intercept { knix_x64_user::TRAP } else { knix_x64_user::INSTRUCTION };
        offset += insn.length;
    }
    map.original.append(code);
    map.regions.push(Region { address, begin, code.len });
    return true;
}

fn seal(map: CodeMap&) -> bool {
    for region in map.regions {
        let end = region.offset + region.size;
        var offset = region.offset;
        while offset < end {
            let insn = knix_x64_user::decode(map.original[offset..end]);
            let next = region.address + ((offset - region.offset + insn.length) as u64);
            if insn.flow == .Jump || insn.flow == .Branch || insn.flow == .Call {
                if mark_at(map, next + (insn.displacement as u64)) == 0 { return false; }
            }
            if offset + insn.length == end && insn.flow != .Jump && insn.flow != .IndirectJump &&
               insn.flow != .Return && insn.flow != .Fault && mark_at(map, next) == 0 { return false; }
            offset += insn.length;
        }
    }
    map.prepared.clear();
    map.prepared.append(map.original[..]);
    for region in map.regions {
        let end = region.offset + region.size;
        var offset = region.offset;
        while offset < end {
            let insn = knix_x64_user::decode(map.original[offset..end]);
            if insn.intercept {
                if insn.length == 1 { map.prepared[offset] = 0xcc; }
                else {
                    map.prepared[offset] = 0x0f;
                    map.prepared[offset + 1] = 0x0b;
                }
            }
            offset += insn.length;
        }
    }
    return true;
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
        retained.push(Region { region.address, offset, region.size });
        offset += region.size;
    }
    map.original.resize(offset, 0);
    map.prepared.resize(offset, 0);
    map.marks.resize(offset, 0);
    map.original.append(addition.original[..]);
    map.prepared.append(addition.prepared[..]);
    map.marks.append(addition.marks[..]);
    for region in addition.regions { retained.push(Region { region.address, offset + region.offset, region.size }); }
    map.regions = retained;
}
