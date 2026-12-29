namespace knix_x64_user;

let INSTRUCTION: u8 = 1;
let TRAP: u8 = 2;
let NO_REGISTER: i64 = -1;
let RSP: i64 = 4;

enum Flow { Next, Branch, Jump, Call, Return, IndirectJump, IndirectCall, Syscall, Fault }
enum Op {
    None, Move, Extend, Address, Add, AddCarry, Subtract, SubtractBorrow, And, Or, Xor, Compare, Test, Not, Negate, Multiply, MultiplyImmediate,
    WideMultiply, SignedWideMultiply, Divide, SignedDivide, Exchange, ExchangeAdd, CompareExchange, CompareExchange16, Increment, Decrement,
    BitTest, BitSet, BitReset, BitComplement, BitScan, CountZeros, PopCount, MoveBigEndian, Crc32,
    ConditionalMove, SetCondition, Shift, Prefetch, VectorMove, VectorScalar, VectorInsertWord, VectorExtractWord, VectorUnpack, VectorFloatMath, VectorCompareBytes, VectorCompareWords, VectorCompareDwords,
    VectorMinBytes, VectorMaxBytes, VectorAddWords, VectorAnd,
    VectorAndNot, VectorOr, VectorXor, VectorAddDwords, VectorAddQwords, VectorSubtractQwords,
    ScalarFloatMove, ScalarFloatMath, ScalarFloatCompare, ScalarFromInteger, ScalarToInteger,
    Push, Pop, Leave, LoadString, MoveString, StoreString,
    StringDirection, CpuId, ReadClock, ReadShadowStack, FxState, FpuControl,
    Breakpoint, Undefined, Halt
}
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
    immediate: u64 = 0,
    displacement: i64 = 0,
    condition: u8 = 0,
    intercept: bool = false,
    aligned: bool = false,
    store: bool = false,
    repeated: bool = false,
    lane: u64 = 0,
}

fn unsigned_imm(code: const u8[:], width: u64) -> u64 {
    var value: u64 = 0;
    for i in width as i64 { value |= (code[i] as u64) << (i * 8); }
    return value;
}

fn sign_extend(value: u64, width: u64) -> u64 {
    let shift = 64 - width * 8;
    return (((value << shift) as! i64) >> shift) as! u64;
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
        operand.displacement = sign_extend(unsigned_imm(code[offset..], displacement), displacement) as! i64;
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
        displacement: sign_extend(unsigned_imm(code[offset..], width), width) as! i64,
        condition: if flow == .Branch { code[offset - 1] & 15 } else { 0 },
        intercept: flow == .Call,
    };
}

fn arithmetic(group: u8) -> Op {
    if group == 0 { return .Add; }
    if group == 1 { return .Or; }
    if group == 2 { return .AddCarry; }
    if group == 3 { return .SubtractBorrow; }
    if group == 4 { return .And; }
    if group == 5 { return .Subtract; }
    if group == 6 { return .Xor; }
    if group == 7 { return .Compare; }
    return .None;
}

fn scalar_float(code: const u8[:], offset: i64&, second: u8, repeat: u8, word: bool, fs: bool, rex: u8) -> Instruction {
    let compare = repeat == 0 && (second == 0x2e || second == 0x2f);
    let scalar_prefix = repeat == 0xf2 || repeat == 0xf3;
    let move = scalar_prefix && (second == 0x10 || second == 0x11);
    let from_integer = scalar_prefix && second == 0x2a;
    let to_integer = scalar_prefix && (second == 0x2c || second == 0x2d);
    let predicate = scalar_prefix && second == 0xc2;
    let math = predicate || scalar_prefix && (second == 0x51 || (second >= 0x58 && second <= 0x5a) || (second >= 0x5c && second <= 0x5f));
    if !compare && !move && !from_integer && !to_integer && !math { return Instruction {}; }
    let width: u64 = if repeat == 0xf2 || (compare && word) { 8 } else { 4 };
    let integer_width: u64 = if (rex & 8) != 0 { 8 } else { 4 };
    let group = (code[offset] >> 3) & 7;
    let destination_width = if to_integer { integer_width } else if second == 0x5a { 12 - width } else { width };
    let reg = register(group + (((rex >> 2) & 1) as i64) * 8, destination_width, true);
    let rm = next_operand(code, offset, rex, if from_integer { integer_width } else { width }, fs);
    if rm.location == .None { return Instruction {}; }
    var comparison: u64 = 0;
    if predicate {
        if offset == code.len { return Instruction {}; }
        comparison = ((code[offset] & 7) as u64) << 17;
        offset += 1;
    }
    let store = move && second == 0x11;
    if rm.location == .Register && !(from_integer && touches_stack(rm)) && !(to_integer && touches_stack(reg)) {
        return Instruction { length: offset };
    }
    let op = if compare { Op.ScalarFloatCompare } else if move { Op.ScalarFloatMove }
             else if from_integer { Op.ScalarFromInteger } else if to_integer { Op.ScalarToInteger } else { Op.ScalarFloatMath };
    let prefix = if compare && word { 0x66 } else { repeat as u64 };
    let wide: u64 = if (from_integer || to_integer) && integer_width == 8 { 0x10000 } else { 0 };
    return Instruction { length: offset, op: op, dst: if store { rm } else { reg }, src: if store { reg } else { rm },
                         immediate: comparison | wide | (prefix << 8) | second, intercept: true, store: store };
}

fn packed_operation(second: u8, word: bool) -> Op {
    if second == 0x14 || second == 0x15 { return .VectorUnpack; }
    if second == 0x51 || second == 0x58 || second == 0x59 || (second >= 0x5c && second <= 0x5f) {
        return .VectorFloatMath;
    }
    if second == 0x54 || (word && second == 0xdb) { return .VectorAnd; }
    if second == 0x55 || (word && second == 0xdf) { return .VectorAndNot; }
    if second == 0x56 || (word && second == 0xeb) { return .VectorOr; }
    if second == 0x57 || (word && second == 0xef) { return .VectorXor; }
    if !word { return .None; }
    if (second >= 0x60 && second <= 0x62) || (second >= 0x68 && second <= 0x6a) ||
       second == 0x6c || second == 0x6d { return .VectorUnpack; }
    if second == 0x74 { return .VectorCompareBytes; }
    if second == 0x75 { return .VectorCompareWords; }
    if second == 0x76 { return .VectorCompareDwords; }
    if second == 0xda { return .VectorMinBytes; }
    if second == 0xde { return .VectorMaxBytes; }
    if second == 0xfd || second == 0xf9 { return .VectorAddWords; }
    if second == 0xfe || second == 0xfa { return .VectorAddDwords; }
    if second == 0xd4 { return .VectorAddQwords; }
    if second == 0xfb { return .VectorSubtractQwords; }
    return .None;
}

fn decode(input: const u8[:]) -> Instruction {
    let limit = if input.len > 15 { 15 } else { input.len };
    let code = input[..limit];
    if code.len == 0 { return Instruction {}; }
    if code.len >= 4 && code[..4] == "\xf3\x0f\x1e\xfa" { return Instruction { length: 4 }; }
    var offset: i64 = 0;
    // Architectural NOP encodings emitted for function alignment.
    var padding: i64 = 0;
    while padding < code.len && code[padding] == 0x66 { padding += 1; }
    if padding < code.len && code[padding] == 0x2e { padding += 1; }
    if padding + 2 < code.len && code[padding] == 0x0f && code[padding + 1] == 0x1f &&
       (code[padding + 2] & 0x38) == 0 {
        offset = padding + 2;
        let operand = next_operand(code, offset, 0, 4, false);
        return if operand.location != .None { Instruction { length: offset } } else { Instruction {} };
    }
    if padding < code.len && code[padding] == 0x90 { return Instruction { length: padding + 1 }; }
    if code.len >= 2 && code[..2] == "\xf3\x90" { return Instruction { length: 2 }; }

    // glibc string routines use addr32 LEA for wrapping 32-bit arithmetic.
    // Truncation at the destination also truncates the address calculation.
    // Restrict this prefix to LEA with a 32-bit destination, never a load.
    if code.len >= 3 && code[0] == 0x67 && code[1] == 0x8d {
        offset = 2;
        let dst = register((code[2] >> 3) & 7, 4, false);
        let src = next_operand(code, offset, 0, 4, false);
        if src.location != .Memory { return Instruction {}; }
        return Instruction { length: offset, op: .Address, dst: dst, src: src, intercept: true };
    }
    var fs = false;
    var word = false;
    var locked = false;
    var repeat: u8 = 0;
    while offset < code.len && (code[offset] == 0x66 || code[offset] == 0x64 || code[offset] == 0xf0 ||
                                ((code[offset] == 0xf2 || code[offset] == 0xf3) && repeat == 0)) {
        if code[offset] == 0x66 { word = true; }
        else if code[offset] == 0x64 { fs = true; }
        else if code[offset] == 0xf0 {
            if locked { return Instruction {}; }
            locked = true;
        } else {
            repeat = code[offset];
        }
        offset += 1;
    }
    // NOTRACK is accepted only on indirect transfers, which still go through the K target check.
    let notrack = !fs && !word && repeat == 0 && offset < code.len && code[offset] == 0x3e;
    if notrack { offset += 1; }
    var rex: u8 = 0;
    if offset < code.len && code[offset] >= 0x40 && code[offset] <= 0x4f {
        rex = code[offset];
        offset += 1;
    }
    if offset >= code.len { return Instruction {}; }
    let opcode = code[offset];
    offset += 1;
    if notrack && opcode != 0xff { return Instruction {}; }
    let exchange = opcode == 0x86 || opcode == 0x87;
    let locked_exchange = opcode == 0x0f && offset < code.len &&
                          (code[offset] == 0xb0 || code[offset] == 0xb1 || code[offset] == 0xc0 || code[offset] == 0xc1 ||
                           (code[offset] == 0xc7 && (rex & 8) != 0 && !word && offset + 1 < code.len && ((code[offset + 1] >> 3) & 7) == 1));
    let locked_arithmetic = (opcode < 0x38 && (opcode & 7) <= 1) ||
                            ((opcode == 0x80 || opcode == 0x81 || opcode == 0x83) &&
                             offset < code.len && (code[offset] & 0x38) != 0x38);
    let increment_group = (opcode == 0xfe || opcode == 0xff) && offset < code.len && (code[offset] & 0x30) == 0;
    let locked_bit = opcode == 0x0f && offset + 1 < code.len && code[offset] == 0xba && (code[offset + 1] & 0x38) >= 0x28;
    if locked && (repeat != 0 || (!exchange && !locked_exchange && !locked_arithmetic && !increment_group && !locked_bit)) {
        return Instruction {};
    }
    var width: u64 = if (rex & 8) != 0 { 8 } else if word { 2 } else { 4 };
    // MOV moffs uses an absolute address instead of ModR/M. Represent
    // it as a checked memory operand, including FS-relative addresses.
    if opcode >= 0xa0 && opcode <= 0xa3 && repeat == 0 && !notrack {
        if offset + 8 > code.len { return Instruction {}; }
        let size: u64 = if (opcode & 1) == 0 {1} else {width};
        let absolute = Operand { location: .Memory, width: size,
                                 displacement: unsigned_imm(code[offset..],8) as! i64, fs_relative: fs };
        let acc = register(0,size,true);
        let store = (opcode & 2) != 0;
        return Instruction { length: offset+8, op: .Move, dst: if store {absolute} else {acc},
                             src: if store {acc} else {absolute}, intercept: true };
    }
    var instruction = Instruction {};

    if opcode == 0xac || opcode == 0xad || opcode == 0xa4 || opcode == 0xa5 || opcode == 0xaa || opcode == 0xab {
        if repeat == 0xf2 { return Instruction {}; }
        if (opcode & 1) == 0 { width = 1; }
        let store = opcode == 0xaa || opcode == 0xab;
        let load = opcode == 0xac || opcode == 0xad;
        let src = Operand { location: .Memory, width: width, reg: 6, fs_relative: fs };
        let dst = Operand { location: .Memory, width: width, reg: 7 };
        return Instruction { length: offset, op: if load { .LoadString } else if store { .StoreString } else { .MoveString },
                             dst: if load { register(0, width, true) } else { dst },
                             src: if store { register(0, width, true) } else { src }, intercept: true, repeated: repeat != 0 };
    }
    let count_zeros = repeat == 0xf3 && opcode == 0x0f && offset < code.len &&
                      (code[offset] == 0xbc || code[offset] == 0xbd || code[offset] == 0xb8);
    let crc32_prefix = repeat == 0xf2 && opcode == 0x0f && offset + 1 < code.len &&
                       code[offset] == 0x38 && (code[offset + 1] == 0xf0 || code[offset + 1] == 0xf1);
    // The branch hint on REP RET does not change the near return semantics.
    if repeat == 0xf3 && opcode == 0xc3 && !word && !fs && rex == 0 {
        return Instruction { length: offset, flow: .Return, intercept: true };
    }
    if repeat != 0 && (opcode != 0x0f || ((word || fs) && !count_zeros && !crc32_prefix)) { return Instruction {}; }
    if !fs && repeat == 0 && (opcode == 0x98 || opcode == 0x99) { return Instruction { length: offset }; }
    if !fs && !word && repeat == 0 && rex == 0 && (opcode == 0xfc || opcode == 0xfd) {
        return Instruction { length: 1, op: .StringDirection, intercept: true, store: opcode == 0xfd };
    }
    // The AMD64 TLS general-dynamic call sequence uses data16 padding
    // followed by REX.W. Its displacement is still relative to the full call.
    if word && rex == 0x48 && opcode == 0xe8 && !fs && repeat == 0 {
        return relative(code, offset, 4, .Call);
    }
    if !fs && !word && rex == 0 {
        if opcode >= 0x70 && opcode <= 0x7f { return relative(code, offset, 1, .Branch); }
        if opcode == 0xeb { return relative(code, offset, 1, .Jump); }
        if opcode == 0xe9 { return relative(code, offset, 4, .Jump); }
        if opcode == 0xe8 { return relative(code, offset, 4, .Call); }
        if opcode == 0xc3 { return Instruction { length: offset, flow: .Return, intercept: true }; }
        if opcode == 0xc2 && offset + 2 <= code.len {
            return Instruction { length: offset + 2, flow: .Return,
                                 immediate: unsigned_imm(code[offset..], 2), intercept: true };
        }
        if opcode == 0xc9 { return Instruction { length: offset, op: .Leave, intercept: true }; }
        if opcode == 0xcc { return Instruction { length: offset, flow: .Fault, op: .Breakpoint, intercept: true }; }
        if opcode == 0xf4 { return Instruction { length: offset, flow: .Fault, op: .Halt, intercept: true }; }
    }
    if !fs && !word && opcode >= 0x50 && opcode <= 0x5f {
        let operand = register((opcode & 7) + ((rex & 1) as i64) * 8, 8, true);
        if opcode < 0x58 { return Instruction { length: offset, op: .Push, src: operand, intercept: true }; }
        return Instruction { length: offset, op: .Pop, dst: operand, intercept: true };
    }
    if !fs && !word && (opcode == 0x68 || opcode == 0x6a) {
        let size: u64 = if opcode == 0x68 { 4 } else { 1 };
        if code.len - offset < (size as i64) { return Instruction {}; }
        let value = sign_extend(unsigned_imm(code[offset..], size), size);
        let src = Operand { location: .Immediate, width: 8, value: value };
        return Instruction { length: offset + (size as i64), op: .Push, src: src, intercept: true };
    }
    if !fs && opcode >= 0xb0 && opcode <= 0xbf {
        if opcode < 0xb8 { width = 1; }
        if code.len - offset < (width as i64) { return Instruction {}; }
        let dst = register((opcode & 7) + ((rex & 1) as i64) * 8, width, rex != 0);
        let src = Operand { location: .Immediate, width: width, value: unsigned_imm(code[offset..], width) };
        return Instruction { length: offset + (width as i64), op: .Move, dst: dst, src: src, intercept: touches_stack(dst) };
    }
    if !fs && opcode >= 0x90 && opcode <= 0x97 {
        let reg = (opcode & 7) + ((rex & 1) as i64) * 8;
        return if reg != RSP { Instruction { length: offset } } else { Instruction {} };
    }
    if !fs && (opcode == 0xa8 || opcode == 0xa9 || (opcode <= 0x3d && (opcode & 7) >= 4 && (opcode & 7) <= 5)) {
        let size: i64 = if (opcode & 1) == 0 { 1 } else if width == 2 { 2 } else { 4 };
        return if code.len - offset >= size { Instruction { length: offset + size } } else { Instruction {} };
    }

    var second: u8 = 0;
    if opcode == 0x0f {
        if offset == code.len { return Instruction {}; }
        second = code[offset];
        offset += 1;
        if !fs && !word && rex == 0 && repeat == 0 {
            if second == 0x05 { return Instruction { length: offset, flow: .Syscall, intercept: true }; }
            if second == 0x0b { return Instruction { length: offset, flow: .Fault, op: .Undefined, intercept: true }; }
            if second == 0xa2 { return Instruction { length: offset, op: .CpuId, intercept: true }; }
            if second == 0x31 { return Instruction { length: offset, op: .ReadClock, intercept: true }; }
            if second >= 0x80 && second <= 0x8f { return relative(code, offset, 4, .Branch); }
        }
        if !fs && !word && repeat == 0 && !locked && second >= 0xc8 && second <= 0xcf {
            let breg = (second & 7) + ((rex & 1) as i64) * 8;
            return if breg != RSP { Instruction { length: offset } } else { Instruction {} };
        }
        if second == 0x38 && !locked && offset < code.len {
            let third = code[offset];
            offset += 1;
            if (third == 0xf0 || third == 0xf1) && offset < code.len {
                let grp = (code[offset] >> 3) & 7;
                if repeat == 0xf2 {
                    let dst_w: u64 = if (rex & 8) != 0 { 8 } else { 4 };
                    let src_w: u64 = if third == 0xf0 { 1 } else if (rex & 8) != 0 { 8 } else if word { 2 } else { 4 };
                    let dst_r = register(grp + (((rex >> 2) & 1) as i64) * 8, dst_w, true);
                    let src_op = next_operand(code, offset, rex, src_w, fs);
                    if src_op.location == .None || touches_stack(dst_r) { return Instruction {}; }
                    return Instruction { length: offset, op: .Crc32, dst: dst_r, src: src_op, intercept: true };
                }
                if repeat == 0 {
                    let reg_op = register(grp + (((rex >> 2) & 1) as i64) * 8, width, rex != 0);
                    let mem_op = next_operand(code, offset, rex, width, fs);
                    if mem_op.location != .Memory || touches_stack(reg_op) { return Instruction {}; }
                    let store = third == 0xf1;
                    return Instruction {
                        length: offset, op: .MoveBigEndian,
                        dst: if store { mem_op } else { reg_op },
                        src: if store { reg_op } else { mem_op },
                        store: store, intercept: true,
                    };
                }
            }
            return Instruction {};
        }
    }
    if offset == code.len { return Instruction {}; }
    if count_zeros {
        let group = (code[offset] >> 3) & 7;
        let source = next_operand(code, offset, rex, width, fs);
        if source.location == .None { return Instruction {}; }
        let dst = register(group + (((rex >> 2) & 1) as i64) * 8, width, rex != 0);
        if second == 0xb8 {
            return Instruction { length: offset, op: .PopCount, dst: dst, src: source, intercept: true };
        }
        return Instruction { length: offset, op: .CountZeros, dst: dst, src: source, store: second == 0xbd, intercept: true };
    }
    if opcode == 0x0f && !locked {
        var end = offset;
        let decoded = scalar_float(code, end, second, repeat, word, fs, rex);
        if decoded.length != 0 { return decoded; }
    }
    if opcode == 0x0f && !fs && !word && repeat == 0 && rex == 0 && second == 0xae &&
       (code[offset] == 0xe8 || code[offset] == 0xf0 || code[offset] == 0xf8) {
        return Instruction { length: offset + 1 }; // LFENCE, MFENCE, SFENCE
    }
    if opcode == 0x0f && !fs && repeat == 0 && (code[offset] & 0xc0) == 0xc0 &&
       (second == 0x51 || second == 0x58 || second == 0x59 || (second >= 0x5c && second <= 0x5f)) {
        return Instruction { length: offset + 1 }; // packed XMM arithmetic
    }
    if opcode == 0x0f && second == 0x5b && (repeat == 0 || repeat == 0xf3) && !fs &&
       (code[offset] & 0xc0) == 0xc0 {
        return Instruction { length: offset + 1 }; // CVTDQ2PS, CVTPS2DQ, CVTTPS2DQ
    }
    let group = (code[offset] >> 3) & 7;
    if repeat == 0xf3 && opcode == 0x0f && second == 0x1e && (code[offset] & 0xf8) == 0xc8 {
        return Instruction { length: offset + 1, op: .ReadShadowStack, intercept: true };
    }
    if !fs && !word && repeat == 0 && opcode == 0x0f && second == 0x18 && group <= 3 {
        let operand = next_operand(code, offset, rex, 1, false);
        if operand.location != .Memory { return Instruction {}; }
        // A prefetch is a hint. Consume the entire address encoding without
        // passing a guest-selected pointer to the host.
        return Instruction { length: offset, op: .Prefetch, intercept: true };
    }
    if !fs && repeat == 0 && opcode == 0x0f && second == 0x1f && group == 0 {
        let operand = next_operand(code, offset, rex, 4, false);
        return if operand.location != .None { Instruction { length: offset } } else { Instruction {} };
    }
    let streaming = opcode == 0x0f && repeat == 0 && (second == 0x2b || (word && second == 0xe7));
    let vector = streaming || opcode == 0x0f &&
        ((repeat == 0 && (second == 0x10 || second == 0x11 || second == 0x28 || second == 0x29)) ||
         ((word || repeat == 0xf3) && (second == 0x6f || second == 0x7f)));
    let scalar = opcode == 0x0f && word && (second == 0x6e || second == 0x7e);
    let lane = opcode == 0x0f && repeat == 0 && (second == 0x12 || second == 0x13 || second == 0x16 || second == 0x17);
    let qword_load = repeat == 0xf3 && second == 0x7e;
    let qword_store = opcode == 0x0f && word && second == 0xd6;
    let packed = if opcode == 0x0f && repeat == 0 { packed_operation(second, word) } else { Op.None };
    let shuffle_low_words = !fs && !word && opcode == 0x0f && repeat == 0xf2 && second == 0x70;
    if repeat != 0 && !vector && !qword_load && !shuffle_low_words { return Instruction {}; }
    let set_condition = opcode == 0x0f && second >= 0x90 && second <= 0x9f;
    let compare_exchange = opcode == 0x0f && (second == 0xb0 || second == 0xb1);
    let exchange_add = opcode == 0x0f && (second == 0xc0 || second == 0xc1);
    let fx_state = opcode == 0x0f && second == 0xae && group <= 1 && !word && (rex & 8) == 0;
    let fpu_control = opcode == 0xd9 && !word && (group == 5 || group == 7);
    let stack_pop = opcode == 0x8f && group == 0 && !word && !locked && repeat == 0;
    let stack_push = opcode == 0xff && group == 6;
    let transfer = opcode == 0xff && (group == 2 || group == 4);
    let byte_shift = opcode == 0xc0 || opcode == 0xd0 || opcode == 0xd2;
    if notrack && !transfer { return Instruction {}; }
    if vector || packed != .None { width = 16; }
    else if transfer || stack_pop || stack_push || qword_load || qword_store || lane { width = 8; }
    else if fpu_control { width = 2; }
    else if set_condition || byte_shift || opcode == 0x80 || opcode == 0x84 || opcode == 0x86 || opcode == 0x88 ||
            opcode == 0x8a || opcode == 0xc6 || opcode == 0xf6 || opcode == 0xfe || (compare_exchange && second == 0xb0) ||
            (exchange_add && second == 0xc0) ||
            (opcode < 0x3c && (opcode & 7) <= 2 && (opcode & 1) == 0) {
        width = 1;
    }
    var reg = register(group + (((rex >> 2) & 1) as i64) * 8, width, rex != 0);
    var rm = next_operand(code, offset, rex, width, fs);
    if rm.location == .None { return Instruction {}; }
    if locked && rm.location != .Memory { return Instruction {}; }
    if stack_pop { return Instruction { length: offset, op: .Pop, dst: rm, intercept: true }; }
    if opcode == 0x0f && word && !fs && second == 0xc5 {
        if offset >= code.len || rm.location != .Register { return Instruction {}; }
        reg.width = 4;
        rm.width = 16;
        return Instruction { length: offset + 1, op: .VectorExtractWord, dst: reg, src: rm,
                             intercept: reg.reg == RSP, lane: ((code[offset] as u64) & 7) * 2 };
    }
    if opcode == 0x0f && word && !fs && second == 0xc4 {
        // PINSRW reads the low word of a GPR or exactly two bytes of memory.
        if offset >= code.len { return Instruction {}; }
        rm.width = 2;
        reg.width = 16;
        return Instruction { length: offset + 1, op: .VectorInsertWord, dst: reg, src: rm,
                             intercept: memory_or_stack(rm), lane: ((code[offset] as u64) & 7) * 2 };
    }
    if shuffle_low_words {
        return if rm.location == .Register && offset < code.len { Instruction { length: offset + 1 } }
               else { Instruction {} };
    }
    if fx_state && rm.location == .Memory {
        return Instruction { length: offset, op: .FxState, dst: rm, store: group == 0, intercept: true };
    }
    if fpu_control && rm.location == .Memory {
        return Instruction { length: offset, op: .FpuControl, dst: rm, src: rm, store: group == 7, intercept: true };
    }

    if stack_push && !word {
        return Instruction { length: offset, op: .Push, src: rm, intercept: true };
    }
    if transfer {
        if fs || word { return Instruction {}; }
        return Instruction { length: offset, src: rm, intercept: true, flow: if group == 2 { .IndirectCall } else { .IndirectJump } };
    }
    if set_condition {
        return Instruction { length: offset, op: .SetCondition, dst: rm, condition: second & 15, intercept: memory_or_stack(rm) };
    }
    if exchange || compare_exchange || exchange_add {
        let memory = rm.location == .Memory;
        if touches_stack(rm) || touches_stack(reg) { return Instruction {}; }
        let op = if exchange { Op.Exchange } else if compare_exchange { Op.CompareExchange } else { Op.ExchangeAdd };
        return Instruction { length: offset, op: op, dst: rm, src: reg, intercept: memory };
    }
    if opcode == 0x0f && second == 0xc7 && group == 1 && (rex & 8) != 0 && !word && rm.location == .Memory {
        rm.width = 16;
        return Instruction { length: offset, op: .CompareExchange16, dst: rm, intercept: true };
    }
    if increment_group {
        let op = if group == 0 { Op.Increment } else { Op.Decrement };
        return Instruction { length: offset, op: op, dst: rm, src: rm, intercept: memory_or_stack(rm) };
    }
    if (opcode == 0xf6 || opcode == 0xf7) && (group == 2 || group == 3) {
        let op = if group == 2 { Op.Not } else { Op.Negate };
        return Instruction { length: offset, op: op, dst: rm, src: rm, intercept: memory_or_stack(rm) };
    }
    if (opcode == 0xf6 || opcode == 0xf7) && group >= 4 && !memory_or_stack(rm) {
        return Instruction { length: offset };
    }
    if (opcode == 0xf6 || opcode == 0xf7) && group >= 4 {
        let op = if group == 4 { Op.WideMultiply } else if group == 5 { Op.SignedWideMultiply }
                 else if group == 6 { Op.Divide } else { Op.SignedDivide };
        return Instruction { length: offset, op: op, src: rm, intercept: true };
    }
    if opcode == 0x0f && (second == 0xbc || second == 0xbd) {
        return Instruction { length: offset, op: .BitScan, dst: reg, src: rm, store: second == 0xbd,
                             intercept: memory_or_stack(rm) || touches_stack(reg) };
    }
    if !fs && opcode == 0x0f && (second == 0xa4 || second == 0xa5 || second == 0xac || second == 0xad) &&
       !memory_or_stack(rm) && !touches_stack(reg) {
        let length = offset + (if (second & 1) == 0 { 1 } else { 0 });
        return if length <= code.len { Instruction { length: length } } else { Instruction {} };
    }
    if !fs && opcode == 0x0f && second == 0x50 && rm.location == .Register && !touches_stack(reg) {
        return Instruction { length: offset };
    }
    if !fs && opcode == 0x0f && (second == 0xa3 || second == 0xab || second == 0xb3 || second == 0xbb) &&
       !memory_or_stack(rm) && !touches_stack(reg) { return Instruction { length: offset }; }
    if opcode == 0x0f && second == 0xba && group >= 4 && offset < code.len {
        if touches_stack(rm) { return Instruction {}; }
        if rm.location == .Register { return Instruction { length: offset + 1 }; }
        let op = if group == 4 { Op.BitTest } else if group == 5 { Op.BitSet } else if group == 6 { Op.BitReset } else { Op.BitComplement };
        let bit = Operand { location: .Immediate, value: code[offset] };
        return Instruction { length: offset + 1, op: op, dst: rm, src: bit, intercept: true };
    }
    if !fs && (opcode == 0x69 || opcode == 0x6b || (opcode == 0x0f && second == 0xaf)) {
        if touches_stack(reg) { return Instruction {}; }
        if opcode == 0x0f {
            if memory_or_stack(rm) { return Instruction { length: offset, op: .Multiply, dst: reg, src: rm, intercept: true }; }
            return Instruction { length: offset };
        }
        let size: u64 = if opcode == 0x6b { 1 } else if width == 2 { 2 } else { 4 };
        let length = offset + (size as i64);
        if length > code.len { return Instruction {}; }
        if !memory_or_stack(rm) { return Instruction { length: length }; }
        let immediate = sign_extend(unsigned_imm(code[offset..], size), size);
        return Instruction {
            length: length, op: .MultiplyImmediate, dst: reg, src: rm, immediate: immediate, intercept: true,
        };
    }
    let shift_group = group == 0 || group == 1 || group == 4 || group == 5 || group == 7;
    if !fs && (byte_shift || opcode == 0xc1 || opcode == 0xd1 || opcode == 0xd3) && shift_group {
        var count = Operand { location: .Immediate, width: 1, value: 1 };
        if opcode == 0xc0 || opcode == 0xc1 {
            if offset == code.len { return Instruction {}; }
            count.value = code[offset];
            offset += 1;
        } else if opcode == 0xd2 || opcode == 0xd3 {
            count = register(1, 1, true);
        }
        return Instruction { length: offset, op: .Shift, dst: rm, src: count, condition: group,
                             intercept: memory_or_stack(rm) };
    }

    var to_register = false;
    var size: u64 = 0;
    if vector || lane || qword_store {
        if fs || (streaming && rm.location != .Memory) { return Instruction {}; }
        if lane && rm.location == .Register && (word || (second & 1) != 0) { return Instruction {}; }
        instruction.op = .VectorMove;
        instruction.aligned = streaming || second == 0x28 || second == 0x29 || (word && (second == 0x6f || second == 0x7f));
        if lane && (second & 4) != 0 { instruction.lane = 8; }
        to_register = second == 0x6f || (!qword_store && second != 0x7f && (second & 1) == 0);
    } else if scalar || qword_load {
        if qword_load && rm.location == .Register { return Instruction { length: offset }; }
        instruction.op = .VectorScalar;
        instruction.store = scalar && second == 0x7e;
        to_register = !instruction.store;
    } else if packed != .None && !fs {
        // UNPCKL/HPS and UNPCKL/HPD interleave the same bit lanes as
        // PUNPCKL/HDQ and PUNPCKL/HQDQ respectively.
        let lanes: u8 = if second == 0x14 { if word { 0x6c } else { 0x62 } }
                        else if second == 0x15 { if word { 0x6d } else { 0x6a } }
                        else { second };
        let key: u64 = if packed == .VectorFloatMath { (if word { 0xf200 } else { 0xf300 }) | (second as u64) }
                       else { lanes };
        return Instruction { length: offset, op: packed, dst: reg, src: rm, immediate: key, aligned: true,
                             intercept: rm.location == .Memory };
    } else if !fs && word && opcode == 0x0f && rm.location == .Register &&
              ((second >= 0x64 && second <= 0x67) || second == 0xf8 || second == 0xfc) {
        // Both operands are XMM registers for these packed integer operations.
        return Instruction { length: offset };
    } else if !fs && word && opcode == 0x0f && second == 0xd7 && rm.location == .Register && !touches_stack(reg) {
        return Instruction { length: offset };
    } else if !fs && opcode == 0x0f && rm.location == .Register && offset < code.len &&
              (second == 0xc6 || (word && (second == 0x70 || ((second == 0x71 || second == 0x72) &&
               (group == 2 || group == 4 || group == 6)) ||
               (second == 0x73 && (group == 2 || group == 3 || group == 6 || group == 7))))) {
        return Instruction { length: offset + 1 };
    } else if opcode == 0x0f && second >= 0x40 && second <= 0x4f {
        instruction.op = .ConditionalMove;
        instruction.condition = second & 15;
        to_register = true;
    } else if opcode == 0x0f && (second == 0xb6 || second == 0xb7 || second == 0xbe || second == 0xbf) {
        instruction.op = if second >= 0xbe { .Extend } else { .Move };
        // Re-decode the byte register form so a legacy AH operand retains its identity.
        if rm.location == .Register && (second & 1) == 0 { rm = register(rm.reg, 1, rex != 0); }
        else { rm.width = if (second & 1) == 0 { 1 } else { 2 }; }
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
        size = if opcode == 0xc6 { 1 } else if width == 2 { 2 } else { 4 };
    } else if opcode == 0x80 || opcode == 0x81 || opcode == 0x83 {
        instruction.op = arithmetic(group);
        size = if opcode == 0x81 { if width == 2 { 2 } else { 4 } } else { 1 };
    } else if opcode == 0x84 || opcode == 0x85 || ((opcode == 0xf6 || opcode == 0xf7) && group == 0) {
        instruction.op = .Test;
        if opcode == 0xf6 { size = 1; }
        if opcode == 0xf7 { size = if width == 2 { 2 } else { 4 }; }
    } else if opcode < 0x3c && (opcode & 7) <= 3 {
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
    instruction.intercept = if vector || lane || qword_store { rm.location == .Memory } else if scalar || qword_load { memory_or_stack(rm) }
                            else { memory_or_stack(rm) || touches_stack(reg) };
    return instruction;
}

fn effective_address(operand: Operand, registers: const u64[:], next_ip: u64, fs_base: u64) -> u64 {
    var address = operand.displacement as! u64;
    if operand.rip_relative { address += next_ip; }
    if operand.fs_relative { address += fs_base; }
    if operand.reg != NO_REGISTER { address += registers[operand.reg]; }
    if operand.index != NO_REGISTER { address += registers[operand.index] * operand.scale; }
    return address;
}

fn mask(width: u64) -> u64 {
    return 0xffffffffffffffff >> (64 - width * 8);
}

fn mul_u64_wide(a: u64, b: u64) -> u64, u64 {
    let a0 = a & 0xffffffff;
    let a1 = a >> 32;
    let b0 = b & 0xffffffff;
    let b1 = b >> 32;
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 32) + (p01 & 0xffffffff) + (p10 & 0xffffffff);
    let lo = (p00 & 0xffffffff) | (mid << 32);
    let hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return lo, hi;
}

fn wide_multiply(width: u64, lhs: u64, rhs: u64, signed: bool) -> u64, u64, bool {
    let bits = mask(width);
    let a = lhs & bits;
    let b = rhs & bits;
    let sign = (1 as u64) << (width * 8 - 1);
    if width < 8 {
        if !signed {
            let prod = a * b;
            let lo = prod & bits;
            let hi = (prod >> (width * 8)) & bits;
            return lo, hi, hi != 0;
        }
        let sa = sign_extend(a, width) as! i64;
        let sb = sign_extend(b, width) as! i64;
        let prod = (sa * sb) as! u64;
        let lo = prod & bits;
        let hi = (prod >> (width * 8)) & bits;
        let expect_hi: u64 = if (lo & sign) != 0 { bits } else { 0 };
        return lo, hi, hi != expect_hi;
    }
    if !signed {
        let lo, hi = mul_u64_wide(a, b);
        return lo, hi, hi != 0;
    }
    let a_neg = (a & sign) != 0;
    let b_neg = (b & sign) != 0;
    let ua = if a_neg { 0 - a } else { a };
    let ub = if b_neg { 0 - b } else { b };
    var lo, hi = mul_u64_wide(ua, ub);
    if a_neg != b_neg {
        lo = 0 - lo;
        hi = ~hi + (if lo == 0 { 1 } else { 0 });
    }
    let expect_hi: u64 = if (lo & sign) != 0 { 0xffffffffffffffff } else { 0 };
    return lo, hi, hi != expect_hi;
}

fn byte_swap(val: u64, width: u64) -> u64 {
    var out: u64 = 0;
    for i in width as i64 {
        let b = (val >> (i * 8)) & 0xff;
        out |= b << (((width as i64) - 1 - i) * 8);
    }
    return out;
}

fn crc32_step(acc: u32, data: u64, width: u64) -> u32 {
    var crc = acc;
    for byte_idx in width as i64 {
        crc ^= ((data >> (byte_idx * 8)) & 0xff) as u32;
        for _ in 8 {
            crc = if (crc & 1) != 0 { (crc >> 1) ^ 0x82f63b78 } else { crc >> 1 };
        }
    }
    return crc;
}

fn divide(width: u64, upper: u64, lower: u64, divisor: u64, signed: bool) -> u64, u64, bool {
    let bits = mask(width);
    let sign = (1 as u64) << (width * 8 - 1);
    let high = upper & bits;
    let low = lower & bits;
    let rhs = divisor & bits;
    let dividend_negative = signed && (high & sign) != 0;
    let divisor_negative = signed && (rhs & sign) != 0;
    let quotient_negative = dividend_negative != divisor_negative;
    let numerator = if dividend_negative { (0 - low) & bits } else { low };
    let denominator = if divisor_negative { (0 - rhs) & bits } else { rhs };
    var remainder = if dividend_negative { (~high + (if low == 0 { 1 } else { 0 })) & bits } else { high };
    // A zero divisor and an oversized quotient both raise the divide exception.
    if remainder >= denominator { return 0, 0, false; }
    var quotient: u64 = 0;
    for i in (width * 8) as i64 {
        let shift = (width * 8) - 1 - (i as u64);
        let carry = (remainder & sign) != 0;
        remainder = ((remainder << 1) | ((numerator >> shift) & 1)) & bits;
        if carry || remainder >= denominator {
            remainder = (remainder - denominator) & bits;
            quotient |= (1 as u64) << shift;
        }
    }
    if signed && quotient > (if quotient_negative { sign } else { sign - 1 }) { return 0, 0, false; }
    return if quotient_negative { (0 - quotient) & bits } else { quotient },
           if dividend_negative { (0 - remainder) & bits } else { remainder }, true;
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

// ROL, ROR, SHL, SHR and SAR. A masked count of zero preserves every flag.
// Iterating at most 63 bits also covers shifts wider than a byte or word.
fn shift(group: u8, width: u64, operand: u64, amount: u64, flags: u64&) -> u64 {
    let bits = mask(width);
    let count = amount & (if width == 8 { 63 as u64 } else { 31 as u64 });
    let sign = (1 as u64) << (width * 8 - 1);
    var value = operand & bits;
    if count == 0 { return value; }
    var carry: u64 = 0;
    for _ in count as i64 {
        if group == 0 || group == 4 {
            carry = value >> (width * 8 - 1);
            value = ((value << 1) & bits) | (if group == 0 { carry } else { 0 });
        } else {
            carry = value & 1;
            let high: u64 = if group == 1 { carry * sign } else if group == 7 { value & sign } else { 0 };
            value = (value >> 1) | high;
        }
    }
    if group >= 4 { let _ = evaluate(.Test, width, value, value, flags); }
    flags = (flags & ~1) | carry;
    if count == 1 {
        let overflow = if group == 0 || group == 4 { ((value & sign) != 0) != (carry != 0) }
                       else if group == 1 { ((value ^ (value << 1)) & sign) != 0 }
                       else { group == 5 && (operand & sign) != 0 };
        flags = (flags & ~0x800) | (if overflow { 0x800 } else { 0 });
    }
    return value;
}

fn evaluate(operation: Op, width: u64, lhs: u64, rhs: u64, flags: u64&) -> u64 {
    let bits = mask(width);
    let left = lhs & bits;
    let right = rhs & bits;
    let sign = (1 as u64) << (width * 8 - 1);
    if operation == .Multiply {
        let left_negative = (left & sign) != 0;
        let right_negative = (right & sign) != 0;
        let left_magnitude = if left_negative { (0 - left) & bits } else { left };
        let right_magnitude = if right_negative { (0 - right) & bits } else { right };
        let limit = if left_negative != right_negative { sign } else { sign - 1 };
        flags &= ~0x801;
        if right_magnitude != 0 && left_magnitude > limit / right_magnitude { flags |= 0x801; }
        return (left * right) & bits;
    }
    let subtract = operation == .Subtract || operation == .Compare || operation == .SubtractBorrow;
    let add = operation == .Add || operation == .AddCarry;
    let carry = if operation == .AddCarry || operation == .SubtractBorrow { flags & 1 } else { 0 };
    let sum = (left + right) & bits;
    let difference = (left - right) & bits;
    let result = (if subtract { difference - carry } else if add { sum + carry } else if operation == .Or { left | right }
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
        if (subtract && (left < right || difference < carry)) || (add && (sum < left || result < sum)) { flags |= 1; }
        let different = left ^ right;
        if (((if subtract { different } else { ~different }) & (left ^ result)) & sign) != 0 { flags |= 2048; }
    }
    return result;
}

// BSF and BSR leave the destination unchanged on a zero input in this model.
fn scan_bits(insn: Instruction, source: u64, flags: u64&) -> u64, bool {
    if insn.op == .BitScan || insn.op == .CountZeros {
        let bits = insn.src.width * 8;
        var count = bits;
        for offset in bits as i64 {
            let index = if insn.store { bits - 1 - (offset as u64) } else { offset as u64 };
            if ((source >> index) & 1) != 0 { count = offset as u64; break; }
        }
        if insn.op == .CountZeros {
            flags = (flags & ~0x41) | (if source == 0 { 1 } else { 0 }) | (if count == 0 { 0x40 } else { 0 });
            return count, true;
        }
        if source == 0 { flags |= 0x40; return 0, false; }
        flags &= ~0x40;
        return if insn.store { bits - 1 - count } else { count }, true;
    }
    if insn.op == .PopCount {
        let bits = insn.src.width * 8;
        let masked = source & mask(insn.src.width);
        var count: u64 = 0;
        for b in bits as i64 {
            if ((masked >> b) & 1) != 0 { count += 1; }
        }
        flags = (flags & ~0x8d5) | (if masked == 0 { 0x40 } else { 0 });
        return count, true;
    }
    return 0, false;
}
