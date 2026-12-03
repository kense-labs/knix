import shim.elf64;

namespace knix_x64_user;

let INSTRUCTION: u8 = 1;
let SYSCALL: u8 = 2;

enum Flow { Next, Branch, Jump, Syscall, Fault }

struct Instruction {
    length: i64 = 0,
    flow: Flow = Flow.Next,
    displacement: i64 = 0,
}

fn operand_length(code: const u8[:]) -> i64 {
    if code.len == 0 { return 0; }
    let mode = code[0] >> 6;
    let base = code[0] & 7;
    if mode == 3 { return 1; }
    var bytes: i64 = 1;
    var displacement: i64 = 0;
    if base == 4 {
        if code.len < 2 { return 0; }
        bytes += 1;
        if mode == 0 && (code[1] & 7) == 5 { displacement = 4; }
    }
    if mode == 1 { displacement = 1; }
    if mode == 2 || (mode == 0 && base == 5) { displacement = 4; }
    if code.len < bytes + displacement { return 0; }
    return bytes + displacement;
}

fn has_destination(op: u8) -> bool { return op == 0x8b || op == 0x8d || op == 0x31; }

// This subset has direct control flow and leaves the native thread stack pointer intact.
fn decode(code: const u8[:]) -> Instruction {
    if code.len == 0 { return Instruction {}; }
    let first = code[0];
    if first == 0x90 { return Instruction { length: 1 }; }
    if first >= 0xb8 && first <= 0xbf && first != 0xbc && code.len >= 5 { return Instruction { length: 5 }; }
    if code.len < 2 { return Instruction {}; }
    if first == 0x0f {
        let second = code[1];
        if second == 0x05 { return Instruction { 2, .Syscall }; }
        if second == 0x0b { return Instruction { 2, .Fault }; }
        if second >= 0x80 && second <= 0x8f && code.len >= 6 {
            return Instruction { 6, .Branch, knix_elf::le32(code, 2) as i32 };
        }
        return Instruction {};
    }
    if first == 0xeb { return Instruction { 2, .Jump, code[1] as i8 }; }
    if first >= 0x70 && first <= 0x7f { return Instruction { 2, .Branch, code[1] as i8 }; }
    if first == 0xe9 && code.len >= 5 { return Instruction { 5, .Jump, knix_elf::le32(code, 1) as i32 }; }

    let prefix: i64 = if first == 0x48 { 1 } else { 0 };
    if code.len < prefix + 2 { return Instruction {}; }
    let op = code[prefix];
    let modrm = code[prefix + 1];
    let mode = modrm >> 6;
    let group = (modrm >> 3) & 7;
    var immediate: i64 = 0;
    if op == 0x80 || op == 0x83 {
        if group != 7 { return Instruction {}; }
        immediate = 1;
    } else if op == 0xf7 {
        if group != 0 { return Instruction {}; }
        immediate = 4;
    } else if has_destination(op) {
        if (op == 0x31 && (mode != 3 || (modrm & 7) == 4)) ||
           (op != 0x31 && group == 4) || (op == 0x8d && mode == 3) { return Instruction {}; }
    } else {
        return Instruction {};
    }
    let operand = operand_length(code[prefix + 1..]);
    let length = prefix + 1 + operand + immediate;
    if operand == 0 || length > code.len { return Instruction {}; }
    return Instruction { length: length };
}

fn prepare(code: u8[:], entry: i64, marks: u8[>..]&) -> bool {
    if entry < 0 || entry >= code.len { return false; }
    marks.clear();
    marks.resize(code.len, 0);
    var offset: i64 = 0;
    while offset < code.len {
        let insn = decode(code[offset..]);
        if insn.length == 0 { return false; }
        marks[offset] = if insn.flow == .Syscall { SYSCALL } else { INSTRUCTION };
        offset += insn.length;
        if offset == code.len && insn.flow != .Jump && insn.flow != .Fault { return false; }
    }
    if marks[entry] == 0 { return false; }

    offset = 0;
    while offset < code.len {
        let insn = decode(code[offset..]);
        if insn.flow == .Jump || insn.flow == .Branch {
            let target = offset + insn.length + insn.displacement;
            if target < 0 || target >= code.len || marks[target] == 0 { return false; }
        }
        offset += insn.length;
    }
    for i in code.len {
        if marks[i] == SYSCALL { code[i + 1] = 0x0b; } // UD2 is handled at the recorded syscall sites.
    }
    return true;
}
