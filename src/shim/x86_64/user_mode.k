import shim.elf64;

namespace knix_x64_user;

let INSTRUCTION: u8 = 1;
let TRAP: u8 = 2;
let NO_REGISTER: i64 = -1;
let RSP: i64 = 4;

enum Flow { Next, Branch, Jump, Call, Return, IndirectJump, IndirectCall, Syscall, Fault }
enum Op { None, Move, Extend, Address, Add, Subtract, And, Or, Xor, Compare, Test, ConditionalMove, VectorMove, Push, Pop }
enum Location { None, Register, HighByte, Memory, Immediate }

struct Operand {
    location: Location = .None,
    width: u64 = 0,
    reg: i64 = NO_REGISTER,
    index: i64 = NO_REGISTER,
    scale: u64 = 1,
    displacement: i64 = 0,
    rip_relative: bool = false,
    fs_relative: bool = false,
    value: u64 = 0,
}

struct Instruction {
    length: i64 = 0,
    flow: Flow = .Next,
    op: Op = .None,
    dst: Operand = Operand {},
    src: Operand = Operand {},
    displacement: i64 = 0,
    condition: u8 = 0,
    intercept: bool = false,
    aligned: bool = false,
}

fn unsigned_imm(code: const u8[:], width: u64) -> u64 {
    var value: u64 = 0;
    for i in width as i64 { value |= (code[i] as u64) << (i * 8); }
    return value;
}

fn sign_extend(value: u64, width: u64) -> u64 {
    let shift = 64 - width * 8;
    return (((value << shift) as i64) >> shift) as u64;
}

fn register(reg: i64, width: u64, has_rex: bool) -> Operand {
    if !has_rex && width == 1 && reg >= 4 && reg <= 7 {
        return Operand { location: .HighByte, width: width, reg: reg - 4 };
    }
    return Operand { location: .Register, width: width, reg: reg };
}

fn next_operand(code: const u8[:], offset: i64&, rex: u8, width: u64, fs: bool) -> Operand {
    if offset >= code.len { return Operand {}; }
    let modrm = code[offset];
    offset += 1;
    let mode = modrm >> 6;
    let base = modrm & 7;
    let extended: i64 = base + ((rex & 1) as i64) * 8;
    if mode == 3 {
        if fs { return Operand {}; }
        return register(extended, width, rex != 0);
    }
    var operand = Operand { location: .Memory, width: width, reg: extended, fs_relative: fs };
    var displacement: u64 = 0;
    if base == 4 {
        if offset >= code.len { return Operand {}; }
        let sib = code[offset];
        offset += 1;
        let index = (sib >> 3) & 7;
        let sib_base = sib & 7;
        if index != 4 || (rex & 2) != 0 {
            operand.index = index + (((rex >> 1) & 1) as i64) * 8;
            operand.scale = (1 as u64) << (sib >> 6);
        }
        operand.reg = sib_base + ((rex & 1) as i64) * 8;
        if mode == 0 && sib_base == 5 { operand.reg = NO_REGISTER; displacement = 4; }
    } else if mode == 0 && base == 5 {
        operand.reg = NO_REGISTER;
        operand.rip_relative = true;
        displacement = 4;
    }
    if mode == 1 { displacement = 1; }
    if mode == 2 { displacement = 4; }
    if displacement != 0 {
        if code.len - offset < (displacement as i64) { return Operand {}; }
        operand.displacement = sign_extend(unsigned_imm(code[offset..], displacement), displacement) as i64;
        offset += displacement as i64;
    }
    return operand;
}

fn touches_stack(operand: Operand) -> bool {
    return operand.location == .Register && operand.reg == RSP;
}

fn memory_or_stack(operand: Operand) -> bool {
    return operand.location == .Memory || touches_stack(operand);
}

fn relative(code: const u8[:], offset: i64, width: u64, flow: Flow) -> Instruction {
    if code.len - offset < (width as i64) { return Instruction {}; }
    return Instruction {
        length: offset + (width as i64),
        flow: flow,
        displacement: sign_extend(unsigned_imm(code[offset..], width), width) as i64,
        intercept: flow == .Call,
    };
}

fn arithmetic(group: u8) -> Op {
    if group == 0 { return .Add; }
    if group == 1 { return .Or; }
    if group == 4 { return .And; }
    if group == 5 { return .Subtract; }
    if group == 6 { return .Xor; }
    if group == 7 { return .Compare; }
    return .None;
}

fn decode(code: const u8[:]) -> Instruction {
    if code.len == 0 { return Instruction {}; }
    var offset: i64 = 0;
    // Architectural NOP encodings emitted for function alignment.
    var padding: i64 = 0;
    if code[0] == 0x66 { padding += 1; }
    if padding < code.len && code[padding] == 0x2e { padding += 1; }
    if padding + 2 < code.len && code[padding] == 0x0f && code[padding + 1] == 0x1f &&
       (code[padding + 2] & 0x38) == 0 {
        offset = padding + 2;
        let operand = next_operand(code, offset, 0, 4, false);
        return if operand.location != .None { Instruction { length: offset } } else { Instruction {} };
    }
    if code[0] == 0x90 { return Instruction { length: 1 }; }
    if code.len >= 2 && code[0] == 0x66 && code[1] == 0x90 { return Instruction { length: 2 }; }

    let fs = code[0] == 0x64;
    if fs { offset += 1; }
    var rex: u8 = 0;
    if offset < code.len && code[offset] >= 0x40 && code[offset] <= 0x4f {
        rex = code[offset];
        offset += 1;
    }
    if offset >= code.len { return Instruction {}; }
    let opcode = code[offset];
    offset += 1;
    var width: u64 = if (rex & 8) != 0 { 8 } else { 4 };
    var instruction = Instruction {};

    if !fs && rex == 0 {
        if opcode >= 0x70 && opcode <= 0x7f { return relative(code, offset, 1, .Branch); }
        if opcode == 0xeb { return relative(code, offset, 1, .Jump); }
        if opcode == 0xe9 { return relative(code, offset, 4, .Jump); }
        if opcode == 0xe8 { return relative(code, offset, 4, .Call); }
        if opcode == 0xc3 { return Instruction { length: offset, flow: .Return, intercept: true }; }
        if opcode == 0xcc || opcode == 0xf4 {
            return Instruction { length: offset, flow: .Fault };
        }
    }
    if !fs && opcode >= 0x50 && opcode <= 0x5f {
        let operand = register((opcode & 7) + ((rex & 1) as i64) * 8, 8, true);
        return Instruction { length: offset, op: if opcode < 0x58 { .Push } else { .Pop }, dst: operand, intercept: true };
    }
    if !fs && opcode >= 0xb8 && opcode <= 0xbf {
        if code.len - offset < (width as i64) { return Instruction {}; }
        let dst = register((opcode & 7) + ((rex & 1) as i64) * 8, width, true);
        let src = Operand { location: .Immediate, width: width, value: unsigned_imm(code[offset..], width) };
        return Instruction { length: offset + (width as i64), op: .Move, dst: dst, src: src, intercept: touches_stack(dst) };
    }
    if !fs && opcode <= 0x3d && (opcode & 7) == 5 && arithmetic(opcode >> 3) != .None {
        return if code.len - offset >= 4 { Instruction { length: offset + 4 } } else { Instruction {} };
    }

    var second: u8 = 0;
    if opcode == 0x0f {
        if offset == code.len { return Instruction {}; }
        second = code[offset];
        offset += 1;
        if !fs && rex == 0 {
            if second == 0x05 { return Instruction { length: offset, flow: .Syscall, intercept: true }; }
            if second == 0x0b { return Instruction { length: offset, flow: .Fault }; }
            if second >= 0x80 && second <= 0x8f { return relative(code, offset, 4, .Branch); }
        }
    }
    if offset == code.len { return Instruction {}; }
    let group = (code[offset] >> 3) & 7;
    if !fs && opcode == 0x0f && second == 0x1f && group == 0 {
        let operand = next_operand(code, offset, rex, 4, false);
        return if operand.location != .None { Instruction { length: offset } } else { Instruction {} };
    }
    let vector = opcode == 0x0f && (second == 0x10 || second == 0x11 || second == 0x28 || second == 0x29);
    let transfer = opcode == 0xff && (group == 2 || group == 4);
    if vector { width = 16; }
    else if transfer { width = 8; }
    else if opcode == 0x80 || opcode == 0x84 || opcode == 0x88 || opcode == 0x8a || opcode == 0xc6 || opcode == 0xf6 {
        width = 1;
    }
    var reg = register(group + (((rex >> 2) & 1) as i64) * 8, width, rex != 0);
    var rm = next_operand(code, offset, rex, width, fs);
    if rm.location == .None { return Instruction {}; }

    if transfer {
        if fs { return Instruction {}; }
        return Instruction { length: offset, src: rm, intercept: true, flow: if group == 2 { .IndirectCall } else { .IndirectJump } };
    }
    if (!fs && opcode == 0xff && group <= 1) || (!fs && opcode == 0xf7 && group == 3) ||
       (!fs && (opcode == 0xc1 || opcode == 0xd1) && (group == 4 || group == 5 || group == 7)) {
        if memory_or_stack(rm) { return Instruction {}; }
        if opcode == 0xc1 {
            if offset == code.len { return Instruction {}; }
            offset += 1;
        }
        return Instruction { length: offset };
    }

    var to_register = false;
    var size: u64 = 0;
    if vector {
        if fs { return Instruction {}; }
        instruction.op = .VectorMove;
        instruction.aligned = second == 0x28 || second == 0x29;
        to_register = (second & 1) == 0;
    } else if opcode == 0x0f && second >= 0x40 && second <= 0x4f {
        instruction.op = .ConditionalMove;
        instruction.condition = second & 15;
        to_register = true;
    } else if opcode == 0x0f && (second == 0xb6 || second == 0xb7) {
        instruction.op = .Move;
        // Re-decode the byte register form so a legacy AH operand retains its identity.
        if rm.location == .Register && second == 0xb6 { rm = register(rm.reg, 1, rex != 0); }
        else { rm.width = if second == 0xb6 { 1 } else { 2 }; }
        to_register = true;
    } else if opcode == 0x63 && width == 8 {
        instruction.op = .Extend;
        rm.width = 4;
        to_register = true;
    } else if opcode == 0x8d && rm.location == .Memory && !fs {
        instruction.op = .Address;
        to_register = true;
    } else if opcode >= 0x88 && opcode <= 0x8b {
        instruction.op = .Move;
        to_register = (opcode & 2) != 0;
    } else if (opcode == 0xc6 || opcode == 0xc7) && group == 0 {
        instruction.op = .Move;
        size = if opcode == 0xc6 { 1 } else { 4 };
    } else if opcode == 0x80 || opcode == 0x81 || opcode == 0x83 {
        instruction.op = arithmetic(group);
        size = if opcode == 0x81 { 4 } else { 1 };
    } else if opcode == 0x84 || opcode == 0x85 || ((opcode == 0xf6 || opcode == 0xf7) && group == 0) {
        instruction.op = .Test;
        if opcode == 0xf6 { size = 1; }
        if opcode == 0xf7 { size = 4; }
    } else if opcode < 0x3c && ((opcode & 7) == 1 || (opcode & 7) == 3) {
        instruction.op = arithmetic(opcode >> 3);
        to_register = (opcode & 2) != 0;
    }
    if instruction.op == .None { return Instruction {}; }
    if size != 0 {
        if code.len - offset < (size as i64) { return Instruction {}; }
        reg = Operand { location: .Immediate, width: width, value: sign_extend(unsigned_imm(code[offset..], size), size) };
        offset += size as i64;
    }
    instruction.length = offset;
    instruction.dst = if to_register { reg } else { rm };
    instruction.src = if to_register { rm } else { reg };
    instruction.intercept = if vector { rm.location == .Memory } else { memory_or_stack(rm) || touches_stack(reg) };
    return instruction;
}

fn prepare(original: const u8[:], code: u8[:], entry: i64, marks: u8[>..]&) -> bool {
    if entry < 0 || entry >= code.len || original.len != code.len { return false; }
    marks.clear();
    marks.resize(code.len, 0);
    var offset: i64 = 0;
    while offset < code.len {
        let insn = decode(original[offset..]);
        if insn.length == 0 { return false; }
        marks[offset] = if insn.intercept { TRAP } else { INSTRUCTION };
        offset += insn.length;
        if offset == code.len && insn.flow != .Jump && insn.flow != .IndirectJump &&
           insn.flow != .Return && insn.flow != .Fault { return false; }
    }
    if marks[entry] == 0 { return false; }

    offset = 0;
    while offset < code.len {
        let insn = decode(original[offset..]);
        if insn.flow == .Jump || insn.flow == .Branch || insn.flow == .Call {
            let target = offset + insn.length + insn.displacement;
            if target < 0 || target >= code.len || marks[target] == 0 { return false; }
        }
        offset += insn.length;
    }
    offset = 0;
    while offset < code.len {
        let insn = decode(original[offset..]);
        if insn.intercept {
            if insn.length == 1 { code[offset] = 0xcc; }
            else {
                code[offset] = 0x0f;
                code[offset + 1] = 0x0b;
            }
        }
        offset += insn.length;
    }
    return true;
}

fn effective_address(operand: Operand, registers: const u64[:], next_ip: u64, fs_base: u64) -> u64 {
    var address = (operand.displacement as u64);
    if operand.rip_relative { address += next_ip; }
    if operand.fs_relative { address += fs_base; }
    if operand.reg != NO_REGISTER { address += registers[operand.reg]; }
    if operand.index != NO_REGISTER { address += registers[operand.index] * operand.scale; }
    return address;
}

fn mask(width: u64) -> u64 {
    return 0xffffffffffffffff >> (64 - width * 8);
}

fn condition(code: u8, flags: u64) -> bool {
    let carry = (flags & 1) != 0;
    let parity = (flags & 4) != 0;
    let zero = (flags & 64) != 0;
    let sign = (flags & 128) != 0;
    let overflow = (flags & 2048) != 0;
    let test = code >> 1;
    let value = if test == 0 { overflow } else if test == 1 { carry } else if test == 2 { zero }
                else if test == 3 { carry || zero } else if test == 4 { sign } else if test == 5 { parity }
                else if test == 6 { sign != overflow } else { zero || sign != overflow };
    return value != ((code & 1) != 0);
}

fn evaluate(operation: Op, width: u64, lhs: u64, rhs: u64, flags: u64&) -> u64 {
    let bits = mask(width);
    let left = lhs & bits;
    let right = rhs & bits;
    let sign = (1 as u64) << (width * 8 - 1);
    let subtract = operation == .Subtract || operation == .Compare;
    let add = operation == .Add;
    let result = (if subtract { left - right } else if add { left + right } else if operation == .Or { left | right }
                  else if operation == .Xor { left ^ right } else { left & right }) & bits;
    var parity = result & 255;
    parity ^= parity >> 4;
    parity ^= parity >> 2;
    parity ^= parity >> 1;
    flags &= ~0x8d5;
    if (parity & 1) == 0 { flags |= 4; }
    if result == 0 { flags |= 64; }
    if (result & sign) != 0 { flags |= 128; }
    if subtract || add {
        if ((left ^ right ^ result) & 16) != 0 { flags |= 16; }
        if (subtract && left < right) || (add && result < left) { flags |= 1; }
        let different = left ^ right;
        if (((if subtract { different } else { ~different }) & (left ^ result)) & sign) != 0 { flags |= 2048; }
    }
    return result;
}
