import platform.darwin_runtime;
import application.darwin_wide;
import shim.aarch64.user_mode;
import shim.elf64;

namespace knix_darwin_text;

let PAGE_SIZE: u64 = knix_darwin_rt::PAGE_SIZE;
let WRITE_PAGE: i32 = knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE;
let EXEC_PAGE: i32 = knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_EXEC;

fn align_down(v: u64, a: u64) -> u64 { return v & ~(a-1); }

// Some linkers place hashes and constants in the same RX PT_LOAD as
// instructions. Section metadata can remove execute permission, never grant it.
struct CodeTail {
    start: u64 = 0,
    limit: u64 = 0,
    copy: u64 = 0,
}

fn set_code_tails(regs: knix_darwin_rt::DarwinRegs&, program: CodeTail, loader: CodeTail) {
    regs.tails[0] = program.start;
    regs.tails[1] = program.limit;
    regs.tails[2] = program.copy;
    regs.tails[3] = loader.start;
    regs.tails[4] = loader.limit;
    regs.tails[5] = loader.copy;
}

fn text_bounds(image: const u8[:], bias: u64, va: u64, len: u64) -> u64, u64 {
    let sh = knix_elf::le64(image, 40);
    let n = knix_elf::le16(image, 60) as i64;
    if knix_elf::le16(image, 58) != 64 || sh > (image.len as u64) ||
       (n as u64) * 64 > (image.len as u64) - sh { return 0, 0; }
    var first = va + len;
    var last: u64 = 0;
    for i in n {
        let h = (sh as i64) + 64*i;
        if (knix_elf::le64(image,h+8) & 6) != 6 { continue; }
        let addr = knix_elf::le64(image,h+16);
        let size = knix_elf::le64(image,h+32);
        if size == 0 { continue; }
        if addr < va-bias || addr >= va-bias+len || size > va-bias+len-addr { return 0, 0; }
        let start = addr + bias;
        if start < first { first = start; }
        if start + size > last { last = start + size; }
    }
    if last <= first || ((first | last) & 3) != 0 { return 0, 0; }
    return first, last;
}

// Relocate a single trailing text fragment. Keep intra-fragment branches
// relative, and keep all address and literal references aimed at the original
// image. Reject any displacement that cannot be represented exactly.
fn relocate_tail(code: u8[:], shift: i64, islands: u8[>..]&, mixed: bool = false, copy: u64 = 0) -> bool {
    for i in code.len / 4 {
        let off = i*4;
        let w = knix_arm64_user::read_le32(code,off);
        if (w & 0x1f000000) == 0x10000000 {
            let imm = (((w >> 5) & 0x7ffff) << 2) | ((w >> 29) & 3);
            let delta = (((imm << 11) as! i32) >> 11) as i64;
            let value = delta - (if (w & 0x80000000) != 0 { shift / 4096 } else { shift });
            if value < -1048576 || value >= 1048576 {
                // A copied library head may lie beyond ADR's 1 MiB range.
                // Preserve the original pointer, including addresses inside
                // the fragment. Use only Rd and preserve NZCV and LR.
                if copy != 0 && !mixed && (w & 0x80000000) == 0 {
                    let rd = w & 31;
                    if rd == 31 {
                        knix_arm64_user::write_le32(code,off,0xd503201f);
                        continue;
                    }
                    let pc = copy+(off as u64);
                    let via = copy+((code.len+islands.len) as u64);
                    let target = ((pc as i64)+value) as! u64;
                    let pages = ((align_down(target,4096) as i64)-(align_down(via,4096) as i64))/4096;
                    let jump, ok = knix_arm64_user::encode_branch_rel26(pc,via);
                    let back, fits = knix_arm64_user::encode_branch_rel26(via+8,pc+4);
                    if !ok || !fits || pages < -1048576 || pages >= 1048576 { return false; }
                    let p = pages as! u32;
                    let pos = islands.len;
                    islands.resize(pos+12,0);
                    knix_arm64_user::write_le32(islands[..],pos,0x90000000 | ((p&3)<<29) | (((p>>2)&0x7ffff)<<5) | rd);
                    knix_arm64_user::write_le32(islands[..],pos+4,0x91000000 | (((target&4095) as u32)<<10) | (rd<<5) | rd);
                    knix_arm64_user::write_le32(islands[..],pos+8,back);
                    knix_arm64_user::write_le32(code,off,jump);
                    continue;
                }
                if !mixed { return false; }
                // An unrepresentable word in a literal pool must never
                // execute with a truncated displacement. Fault on fetch.
                knix_arm64_user::write_le32(code,off,0);
                continue;
            }
            let bits = value as! u32;
            knix_arm64_user::write_le32(code,off,(w & 0x9f00001f) | ((bits & 3)<<29) | (((bits>>2)&0x7ffff)<<5));
            continue;
        }
        let literal = (w & 0x3b000000) == 0x18000000;
        var delta: i64 = 0;
        var mask: u32 = 0;
        var bound: i64 = 0;
        if (w & 0x7c000000) == 0x14000000 {
            delta = (((w << 6) as! i32) >> 6);
            mask = 0x03ffffff;
            bound = 33554432;
        } else if literal || (w & 0xff000000) == 0x54000000 || (w & 0x7e000000) == 0x34000000 {
            delta = (((w << 8) as! i32) >> 13);
            mask = 0x00ffffe0;
            bound = 262144;
        } else if (w & 0x7e000000) == 0x36000000 {
            delta = (((w << 13) as! i32) >> 18);
            mask = 0x0007ffe0;
            bound = 8192;
        } else { continue; }
        if !literal && i+delta >= 0 && i+delta < code.len/4 { continue; }
        var value = delta - shift/4;
        if value < -bound || value >= bound {
            if literal || mask == 0x03ffffff {
                if !mixed { return false; }
                knix_arm64_user::write_le32(code,off,0);
                continue;
            }
            // Keep conditional branches local; a plain B has the longer reach.
            let distance = (code.len+islands.len)/4-i;
            let far = value-distance;
            if distance >= bound || far < -33554432 || far >= 33554432 { return false; }
            let pos = islands.len;
            islands.resize(pos+4,0);
            knix_arm64_user::write_le32(islands[..],pos,0x14000000 | ((far as! u32)&0x03ffffff));
            value = distance;
        }
        var bits = value as! u32;
        if (mask & 1) == 0 { bits = bits << 5; }
        knix_arm64_user::write_le32(code,off,(w & ~mask) | (bits & mask));
    }
    return true;
}

// Darwin reserves x18 and may clear it on preemption. Keep the Linux
// value in a private, non-executable page. Only instructions with a real
// x18 operand need a helper. The helper saves two scratch registers,
// executes the original operation with the virtual register, then returns
// without changing NZCV. No host ABI call is made from guest code.
fn operand_mask(w: u32) -> u32 {
    // Bit 0: Rd/Rt, 1: Rn, 2: Rm, 3: Rt2/Ra.
    if (w & 0x1f000000) == 0x10000000 || (w & 0x1f800000) == 0x12800000 { return 1; }
    if (w & 0x1f000000) == 0x11000000 || (w & 0x1f800000) == 0x12000000 ||
       (w & 0x1f800000) == 0x13000000 { return 3; }
    // Integer one-source instructions (RBIT, REV16, REV32, REV, CLZ,
    // CLS) have two GPR operands. Bit 30 distinguishes them from DP-2.
    if (w & 0x7fff0000) == 0x5ac00000 && ((w>>10)&63) <= 5 { return 3; }
    if (w & 0x1f000000) == 0x0a000000 || (w & 0x1f000000) == 0x0b000000 ||
       (w & 0x1fe00000) == 0x1a800000 || (w & 0x5fe00000) == 0x1ac00000 ||
       (w & 0x1f800000) == 0x13800000 { return 7; }
    // ADC, ADCS, SBC and SBCS (including NGC aliases) use three GPRs.
    // NZCV flows through the helper unchanged except for the guest instruction.
    if (w & 0x1fe0fc00) == 0x1a000000 { return 7; }
    if (w & 0x1fe00000) == 0x1a400000 { return if (w & 0x800) == 0 { 6 } else { 2 }; }
    if (w & 0x1f000000) == 0x1b000000 { return 15; }
    // Scalar FP/integer conversions and FMOV use one GPR and one
    // independent vector operand. Do not rewrite V18 as a GPR.
    // Fixed-point FCVTZS/U write Rd; SCVTF/UCVTF read Rn. Bits 15:10
    // encode the scale, so the unscaled conversion mask cannot match.
    if (w & 0x7f3e0000) == 0x1e180000 { return 1; }
    if (w & 0x7f3e0000) == 0x1e020000 { return 2; }
    if (w & 0x7f20fc00) == 0x1e200000 {
        let op = (w>>16)&7;
        return if op == 2 || op == 3 || op == 7 { 2 } else { 1 };
    }
    let copy = w & 0xbfe0fc00;
    if copy == 0x0e003c00 || copy == 0x0e002c00 { return 1; }
    if copy == 0x0e000c00 || copy == 0x0e001c00 { return 2; }
    // Structure loads/stores address memory through Rn and optionally
    // post-index with Rm. The transferred lanes are vector registers.
    if (w & 0xbe000000) == 0x0c000000 { return if (w&0x00800000)!=0 { 6 } else { 2 }; }
    // Acquire/release loads and stores (LDAR/STLR, including byte and
    // halfword widths) use Rt and Rn. Exclude the exclusive pair class.
    if (w & 0x3fbf7c00) == 0x089f7c00 { return 3; }
    // SIMD loads/stores use vector registers for Rt/Rt2 and GPRs for addresses.
    let vector = (w & 0x04000000) != 0;
    if (w & 0x3a000000) == 0x28000000 { return if vector { 2 } else { 11 }; }
    if (w & 0x3b000000) == 0x39000000 || (w & 0x3b200000) == 0x38000000 { return if vector { 2 } else { 3 }; }
    if (w & 0x3b200c00) == 0x38200800 { return if vector { 6 } else { 7 }; }
    if (w & 0x7e000000) == 0x34000000 || (w & 0x7e000000) == 0x36000000 { return 1; }
    return 0;
}

// A TPIDR_EL0 read needs only its destination register. The cell is
// updated on resume and on MSR, never populated with host TLS.
fn tls_site(code: u8[:], i: i64, pc: u64, cell: u64, pool: u64, helpers: u8[>..]&, rt: u32) -> bool {
    if pool == 0 || rt == 18 || rt == 31 || helpers.len+12 > knix_wide::BANK { return false; }
    let dest = pool+(helpers.len as u64);
    let branch, fits = knix_arm64_user::encode_branch_rel26(pc,dest);
    let back, valid = knix_arm64_user::encode_branch_rel26(dest+8,pc+4);
    let delta = ((cell as i64)-(align_down(dest,4096) as i64))/4096;
    if !fits || !valid || delta < -1048576 || delta >= 1048576 { return false; }
    let pages = delta as! u32;
    var words: u8[12] = [0;12];
    knix_arm64_user::write_le32(words[..],0,0x90000000 | ((pages&3)<<29) | (((pages>>2)&0x7ffff)<<5) | rt);
    knix_arm64_user::write_le32(words[..],4,0xf9400400 | (rt<<5) | rt);
    knix_arm64_user::write_le32(words[..],8,back);
    helpers.append(words[..]);
    knix_arm64_user::write_le32(code,i*4,branch);
    return true;
}

// In a large text segment a direct branch may not reach either bank.
// Short backwards loops are one source of repeatedly executed sites.
fn loop_site(code: const u8[:], i: i64) -> bool {
    for j in i+1..min(i+193,code.len/4) {
        let op = knix_arm64_user::read_le32(code,j*4);
        var offset: i64 = 0;
        if (op&0xff000010)==0x54000000 || (op&0x7e000000)==0x34000000 {
            offset = ((op<<8) as! i32)>>13;
        } else if (op&0x7e000000)==0x36000000 {
            offset = ((op<<13) as! i32)>>18;
        } else if (op&0xfc000000)==0x14000000 {
            offset = ((op<<6) as! i32)>>6;
        } else if op==0xd65f03c0 { break; }
        if j+offset<=i && offset>=-512 { return true; }
    }
    return false;
}

// Unrolled computations can run hundreds of instructions between
// branches. Every x18 operation in such a block executes on each call,
// even when no back edge appears in the local loop scan.
fn block_end(code: const u8[:], i: i64) -> i64 {
    for j in i..code.len/4 {
        let w = knix_arm64_user::read_le32(code,j*4);
        if (w&0x7c000000)==0x14000000 || (w&0x7c000000)==0x34000000 ||
           (w&0xff000000)==0x54000000 || (w&0xfe000000)==0xd6000000 { return j; }
    }
    return code.len/4;
}

fn relay_site(code: u8[:], i: i64, pc: u64, cell: u64, pool: u64, helpers: u8[>..]&,
              relay: knix_wide::Relay&, w: u32, fields: u32) -> bool {
    let via = relay.start+(relay.code.len as u64);
    let cb = (w&0x7e000000)==0x34000000;
    let tb = (w&0x7e000000)==0x36000000;
    let size: i64 = if cb || tb { 12 } else { 8 };
    if via+(size as u64)>relay.limit { return false; }
    let branch, fits = knix_arm64_user::encode_branch_rel26(pc,via);
    let back, valid = knix_arm64_user::encode_branch_rel26(via+4,pc+4);
    if !fits || !valid { return false; }
    var pair: u8[12] = [0;12];
    var op = w;
    if cb || tb {
        // Return via the third word for the taken path. direct_site sees
        // the short branch relative to the relay, not the original PC.
        let delta: i64 = if cb { ((w<<8) as! i32)>>13 } else { ((w<<13) as! i32)>>18 };
        let taken, ok = knix_arm64_user::encode_branch_rel26(via+8,((pc as i64)+delta*4) as! u64);
        if !ok { return false; }
        knix_arm64_user::write_le32(pair[..],8,taken);
        op = (w & (if cb { 0xff00001f } else { 0xfff8001f })) | (2<<5);
    }
    if (w&0xfffffc1f)==0xd4296400 {
        if !tls_site(pair[..],0,via,cell,pool,helpers,(w>>5)&31) { return false; }
    } else if !direct_site(pair[..],0,via,cell,pool,helpers,knix_wide::BANK,op,fields,pc) { return false; }
    knix_arm64_user::write_le32(pair[..],4,back);
    relay.code.append(pair[..size]);
    knix_arm64_user::write_le32(code,i*4,branch);
    return true;
}

// A frequently called leaf can dominate runtime without a local loop.
// Count direct incoming branches per KiB, saturating at the priority
// threshold. Conditional tests in hot loops need a relay as well;
// otherwise each iteration still incurs two signal transitions.
// Local loops alone are a poor predictor when a large image has only
// a few free relay pages. Count incoming branches over larger regions
// as well, so early cold loops cannot crowd out shared library routines.
// Align regions to the ELF image, independently of the host load address.
let RELAY_REGION: i64 = 8*1024*1024;
let SHARED_TARGETS: u16 = 1024;

fn incoming_branches(code: const u8[:], hits: u16[>..]&, regions: u32[>..]&, bias: i64) {
    regions.resize(1+(bias+code.len)/RELAY_REGION,0);
    hits.resize((code.len+1023)/1024,0);
    for i in code.len/4 {
        let w = knix_arm64_user::read_le32(code,i*4);
        if (w&0x7c000000)!=0x14000000 { continue; }
        let target = i+(((w<<6) as! i32)>>6);
        if target < 0 || target >= code.len/4 { continue; }
        regions[(bias+target*4)/RELAY_REGION]+=1;
        let bucket = target/256;
        if hits[bucket]<SHARED_TARGETS { hits[bucket]+=1; }
    }
}

fn relay_room(relay: const knix_wide::Relay&) -> bool {
    if relay.start==0 { return false; }
    let bytes = (relay.code.len as u64)+8;
    return bytes <= relay.limit-relay.start;
}

fn indirect_x18(w: u32) -> bool {
    return w == 0xd61f0240 || w == 0xd63f0240 || w == 0xd65f0240;
}

fn patch_virtual_register(code: u8[:], base: u64, stub: u64, helpers: u8[>..]&, wide: knix_wide::Builder&) -> bool {
    let cell = stub + PAGE_SIZE;
    let pool = cell + PAGE_SIZE;
    // Assembly routines can reserve an odd number of words and access
    // locals via FP. Do not introduce an SP-relative spill in such a
    // frame. Keep alternate epilogues on the stackless path as well.
    var unaligned_frame = false;
    var end: i64 = 0;
    var unrolled = false;
    var regions: u32[>..] = [];
    var cutoff: u32 = 0;
    let bias = ((base-wide.base)% (RELAY_REGION as u64)) as i64;
    var hits: u16[>..] = [];
    // Only scan for shared targets when the banks can leave a gap
    // between their respective 128 MiB direct branch ranges.
    let relays = wide.left.start!=0 || wide.right.start!=0;
    if relays && wide.high+(knix_wide::BANK as u64)>=wide.low+256*1024*1024 {
        incoming_branches(code,hits,regions,bias);
        // Prefer regions with at least a quarter of the peak branch count.
        for j in regions.len { cutoff=max(cutoff,regions[j]/4); }
    }
    for i in code.len / 4 {
        let w = knix_arm64_user::read_le32(code,i*4);
        if w == 0x910003fd { unaligned_frame = false; } // mov x29,sp
        if (w&0xbfc003ff)==0x910003ff && (w&0x3c00)!=0 { unaligned_frame = true; }
        let rd = w & 31;
        let rn = (w>>5) & 31;
        let rm = (w>>16) & 31;
        let ra = (w>>10) & 31;
        if wide.cell != 0 && (w&0xfffffc1f)==0xd4296400 {
            let pc = base+(i as u64)*4;
            if tls_site(code,i,pc,wide.cell,wide.low,wide.before,rn) ||
               tls_site(code,i,pc,wide.cell,wide.high,wide.after,rn) { continue; }
            // TLS reads need one signal transition, versus two for x18.
            // In a crowded relay region favor frequently called code.
            if relays && (hits.len==0 || regions[(bias+i*4)/RELAY_REGION]>=cutoff || hits[i/256]>=SHARED_TARGETS/2 ||
                          (code.len as u64)<=wide.left.limit-wide.left.start) {
                if relay_room(wide.left) &&
                   relay_site(code,i,pc,wide.cell,wide.low,wide.before,wide.left,w,0) { continue; }
                if relay_room(wide.right) {
                    let _ = relay_site(code,i,pc,wide.cell,wide.high,wide.after,wide.right,w,0);
                }
            }
            continue;
        }
        if rd != 18 && rn != 18 && rm != 18 && ra != 18 { continue; }
        // BR, BLR and RET x18 use the thread's virtual Linux register.
        if wide.base != 0 && indirect_x18(w) {
            if !knix_wide::append_indirect(wide,base+(i as u64)*4,w == 0xd63f0240) { return false; }
            knix_arm64_user::write_le32(code,i*4,knix_wide::ENTER);
            continue;
        }
        let mask = operand_mask(w);
        var fields: u32 = 0;
        if (mask & 1) != 0 && rd == 18 { fields |= 1; }
        if (mask & 2) != 0 && rn == 18 { fields |= 32; }
        if (mask & 4) != 0 && rm == 18 { fields |= 65536; }
        if (mask & 8) != 0 && ra == 18 { fields |= 1024; }
        if fields == 0 { continue; }
        if wide.base != 0 {
            // Use a branch within imm26 range at either end of the image.
            // Register 31 in logical instructions denotes zero, not SP.
            let eligible = !unaligned_frame && (rn != 31 || (mask&2)==0 ||
                           (w&0x1f000000)==0x0a000000 || (w&0x3b000000)==0x39000000);
            if wide.low != 0 && eligible &&
               (direct_site(code,i,base,wide.cell,wide.low,wide.before,knix_wide::BANK,w,fields) ||
                direct_site(code,i,base,wide.cell,wide.high,wide.after,knix_wide::BANK,w,fields)) { continue; }
            let pc = base+(i as u64)*4;
            if eligible && relays {
                let priority = hits.len>0 && hits[i/256]>=SHARED_TARGETS;
                let left = relay_room(wide.left);
                let right = relay_room(wide.right);
                // Scan forward before changing instructions to branches.
                // Reuse the original boundary for every site in the run.
                if (left || right) && i >= end {
                    end = block_end(code,i);
                    unrolled = end-i >= 512;
                }
                let hot = hits.len==0 || regions[(bias+i*4)/RELAY_REGION]>=cutoff;
                if (left || right) && (priority || unrolled || (hot && loop_site(code,i))) &&
                   ((left && relay_site(code,i,pc,wide.cell,wide.low,wide.before,wide.left,w,fields)) ||
                    (right && relay_site(code,i,pc,wide.cell,wide.high,wide.after,wide.right,w,fields))) { continue; }
            }
            var scratch: u32 = 9;
            while scratch == rn || scratch == rd || scratch == rm || scratch == ra { scratch += 1; }
            if !knix_wide::append_site(wide,base+(i as u64)*4,w,fields,scratch) { return false; }
            knix_arm64_user::write_le32(code,i*4,knix_wide::ENTER);
            continue;
        }
        if !direct_site(code,i,base,cell,pool,helpers,32768,w,fields) { return false; }
    }
    return true;
}

// Emit only after every branch and stack displacement is known to fit.
// A large image can fall back to a signal slot without undoing any edits.
fn direct_site(code: u8[:], i: i64, base: u64, cell: u64, pool: u64, helpers: u8[>..]&,
               capacity: i64, w: u32, fields: u32, origin: u64 = 0) -> bool {
    let rd = w & 31;
    let rn = (w>>5) & 31;
    let rm = (w>>16) & 31;
    let ra = (w>>10) & 31;
    let mask = operand_mask(w);
    // A replacement that changes SP would invalidate the scratch frame.
    if rd == 31 && ((w & 0x3f000000) == 0x11000000 ||
       (w & 0x3fe00000) == 0x0b200000) { return false; }
    var a: u32 = 9;
    while a == rn || a == rd || a == rm || a == ra { a += 1; }
    var b = a+1;
    while b == rn || b == rd || b == rm || b == ra { b += 1; }
    let pc = base + (i as u64)*4;
    if pool == 0 { return false; }
    let dest = pool + (helpers.len as u64);
    let branch, fits = knix_arm64_user::encode_branch_rel26(pc,dest);
    if !fits || helpers.len + 36 > capacity { return false; }
    var words: u8[36] = [0;36];
    // stp a,b,[sp,#-16]! / adrp b,cell / ldr a,[b] / op /
    // str a,[b] / ldp a,b,[sp],#16 / b continuation
    let save = 0xa9bf0000 | (b<<10) | (31<<5) | a;
    let restore = 0xa8c10000 | (b<<10) | (31<<5) | a;
    knix_arm64_user::write_le32(words[..],0,save);
    let distance = ((cell as i64)-(align_down(dest+4,4096) as i64))/4096;
    if distance < -1048576 || distance >= 1048576 { return false; }
    let pages = distance as! u32;
    knix_arm64_user::write_le32(words[..],4,0x90000000 | ((pages&3)<<29) | (((pages>>2)&0x7ffff)<<5) | b);
    knix_arm64_user::write_le32(words[..],8,0xf9400000 | (b<<5) | a);
    var op = w ^ ((a ^ 18)*fields);
    let cb = (w & 0x7e000000) == 0x34000000;
    let tb = (w & 0x7e000000) == 0x36000000;
    if cb || tb {
        var delta: i64 = ((w << 8) as! i32) >> 13;
        if tb { delta = ((w << 13) as! i32) >> 18; }
        let taken, ok = knix_arm64_user::encode_branch_rel26(dest+32,((pc as i64)+delta*4) as u64);
        if !ok { return false; }
        op = (op & (if cb { 0xff00001f } else { 0xfff8001f })) | (4<<5);
        knix_arm64_user::write_le32(words[..],28,restore);
        knix_arm64_user::write_le32(words[..],32,taken);
    } else {
        // Account for the temporary 16-byte frame on SP-relative operands.
        if rn == 31 && (mask & 2) != 0 {
            if (w & 0x7fc00000) == 0x11000000 {
                if ((w>>10)&4095) >= 4080 { return false; }
                op += 16<<10;
            } else if (w & 0x1f000000) == 0x11000000 ||
                      (w & 0x1fe00000) == 0x0b200000 { return false; }
            else if (w & 0x3b800000) == 0x29000000 {
                let extra: u32 = if (w & 0x80000000) != 0 { 2 } else { 4 };
                let imm = (w>>15)&127;
                if imm >= 64-extra && imm < 64 { return false; }
                op = (op & 0xffc07fff) | (((imm+extra)&127)<<15);
            } else if (w & 0x3b000000) == 0x39000000 {
                let extra: u32 = 16 >> (w>>30);
                if ((w>>10)&4095) >= 4096-extra { return false; }
                op += extra<<10;
            } else if (w & 0x3a000000) == 0x38000000 || (w & 0x3a000000) == 0x28000000 { return false; }
        }
        if (w & 0x1f000000) == 0x10000000 {
            knix_arm64_user::write_le32(words[..],12,op);
            // A relay changes where the helper returns, never the PC
            // used for ADR/ADRP address calculations.
            let source = if origin != 0 { origin } else { pc };
            let shift = if (w & 0x80000000) != 0 {
                (align_down(dest+12,4096) as i64)-(align_down(source,4096) as i64)
            } else { ((dest+12) as i64)-(source as i64) };
            var unused: u8[>..] = [];
            if !relocate_tail(words[12..16],shift,unused) || unused.len > 0 { return false; }
            op = knix_arm64_user::read_le32(words[..],12);
        }
    }
    knix_arm64_user::write_le32(words[..],12,op);
    knix_arm64_user::write_le32(words[..],16,0xf9000000 | (b<<5) | a);
    knix_arm64_user::write_le32(words[..],20,restore);
    let back, valid = knix_arm64_user::encode_branch_rel26(dest+24,pc+4);
    if !valid { return false; }
    knix_arm64_user::write_le32(words[..],24,back);
    helpers.append(words[..(if cb || tb { 36 } else { 28 })]);
    knix_arm64_user::write_le32(code,i*4,branch);
    return true;
}

fn install_pool(pool: u64, helpers: u8[:]) -> bool {
    if helpers.len == 0 { return true; }
    let size = align_down((helpers.len as u64)+PAGE_SIZE-1,PAGE_SIZE);
    let _, valid = knix_arm64_user::validate_and_patch_segment(helpers,pool,0);
    if !valid || knix_darwin_rt::sys_mprotect(pool,size,WRITE_PAGE) != 0 { return false; }
    let _ = knix_darwin_rt::knix_darwin_write_mem(pool,helpers[0],helpers.len as u64);
    if knix_darwin_rt::sys_mprotect(pool,size,EXEC_PAGE) != 0 { return false; }
    knix_darwin_rt::sys_icache_invalidate(pool,size);
    return true;
}

// Some Linux libraries contain feature probes for optional CPU extensions.
// The guest advertises no such extensions. If one of those instructions is
// reached, raise an undefined-instruction fault, never read a host register.
// Darwin can trap MRS CTR_EL0. KNix enforces W^X and synchronizes the
// instruction cache on every transition to executable pages. Advertise
// IDC/DIC to guest cache maintenance code via MOVZ Wt,#0x3000,LSL #16.
fn cache_type_move(rt: u32) -> u32
    requires rt <= 31
    ensures encoding: result == 0x52a60000 + rt
    ensures bounded: result >= 0x52a60000 && result <= 0x52a6001f
{
    return 0x52a60000 + rt;
}

fn lower_optional_cpu_ops(code: u8[:]) {
    for i in code.len/4 {
        // All optional operations below have a D4 or D5 high byte.
        // The independent validation pass still visits every instruction.
        if (code[i*4+3]&0xfe) != 0xd4 { continue; }
        let w = knix_arm64_user::read_le32(code,i*4);
        let op = w & 0xffffffe0;
        if op == 0xd53b0020 {
            knix_arm64_user::write_le32(code,i*4,cache_type_move(w & 31));
            continue;
        }
        // LLVM emits HLT #0 in unreachable blocks. Retain a fatal guest fault
        // without ever installing a host HLT instruction.
        if w == 0xd4400000 ||
           op == 0xd50b7480 || op == 0xd50b7460 || // MTE cache operations
           op == 0xd53b42e0 || op == 0xd51b42e0 || w == 0xd503409f || w == 0xd503419f || // TCO
           op == 0xd53b4240 || op == 0xd51b4240 || // SVCR
           (w & 0xfffff8ff) == 0xd503407f && (w & 0x600) != 0 || // SMSTART/SMSTOP
           op == 0xd5380000 || // MIDR_EL1
           op == 0xd53b2520 || op == 0xd50b7740 || op == 0xd52b7760 || w == 0xd52b773f || // GCS
           op == 0xd53ba280 || op == 0xd51ba280 || // POR_EL0
           op == 0xd53bd0a0 || op == 0xd51bd0a0 { // TPIDR2_EL0
            knix_arm64_user::write_le32(code,i*4,0); // UDF #0
        }
    }
}

fn fragment(begin: u64, end: u64, dest: u64, stub: u64, helper_base: u64,
            tail: CodeTail&, helpers: u8[>..]&, wide: knix_wide::Builder&,
            head_target: CodeTail, tail_target: CodeTail, mixed: bool = false) -> bool {
    if end <= begin || end-begin > PAGE_SIZE || tail.limit != 0 { return false; }
    let size = end-begin;
    let copy = dest + (begin & (PAGE_SIZE-1));
    var code: u8[>..] = [];
    code.resize(size as i64,0);
    let _ = knix_darwin_rt::knix_darwin_read_mem(code[0],begin,size);
    // Literal pools in stripped .text have no mapping symbols. Keep their
    // original bytes read-only. The executable view can only trap on unknown
    // system encodings. Never accept raw exceptions or reserved trap words.
    if mixed {
        lower_optional_cpu_ops(code[..]);
        for i in code.len/4 {
            let w = knix_arm64_user::read_le32(code[..],i*4);
            if knix_arm64_user::classify_insn(w) == .Forbidden {
                if (w>>24) == 0xd4 {
                    let kind = w & 0xffe0001f;
                    if kind == 0xd4000001 || kind == 0xd4000002 || kind == 0xd4000003 ||
                       kind == 0xd4200000 || kind == 0xd4400000 ||
                       kind == 0xd4a00001 || kind == 0xd4a00002 || kind == 0xd4a00003 { return false; }
                }
                knix_arm64_user::write_le32(code[..],i*4,0);
            }
        }
    }
    var branches: u8[>..] = [];
    branches.resize(4,0);
    let continuation, fits = knix_arm64_user::encode_branch_rel26(copy+size,end);
    if mixed && !fits { return false; }
    if fits { knix_arm64_user::write_le32(branches[..],0,continuation); }
    if !relocate_tail(code[..],(copy as i64)-(begin as i64),branches,mixed,copy) { return false; }
    code.append(branches[..]);
    // Relocation restores external branch targets to their original PCs.
    // Redirect direct calls between fragments before validating the copy,
    // including long branches emitted for conditional exits.
    link_fragments(code[..],copy,head_target,tail_target);
    if copy-dest+(code.len as u64)>2*PAGE_SIZE { return false; }
    lower_optional_cpu_ops(code[..]);
    let _, valid = knix_arm64_user::validate_and_patch_segment(code[..],copy,stub);
    if !valid || !patch_virtual_register(code[..],copy,helper_base,helpers,wide) { return false; }
    if knix_darwin_rt::sys_mprotect(dest,2*PAGE_SIZE,WRITE_PAGE) != 0 { return false; }
    let _ = knix_darwin_rt::knix_darwin_write_mem(copy,code[0],code.len as u64);
    if knix_darwin_rt::sys_mprotect(dest,2*PAGE_SIZE,EXEC_PAGE) != 0 { return false; }
    knix_darwin_rt::sys_icache_invalidate(dest,2*PAGE_SIZE);
    tail = CodeTail { begin,end,copy };
    return true;
}

fn link_fragments(code: u8[:], base: u64, head: const CodeTail&, tail: const CodeTail&) {
    if head.limit == 0 && tail.limit == 0 { return; }
    for i in code.len/4 {
        if (code[i*4+3]&0x7c) != 0x14 { continue; }
        let word = knix_arm64_user::read_le32(code,i*4);
        link_fragment(code,i*4,base+((i*4) as u64),word,head,tail);
    }
}

// A shared library's PLT often shares a page with non-code metadata.
// Direct calls can reach the validated copy without faulting on each call.
// Preserve the link bit and leave indirect calls and data addresses alone.
fn link_fragment(code: u8[:], offset: i64, pc: u64, word: u32, head: const CodeTail&, tail: const CodeTail&) {
    let delta = (((word << 6) as! i32) >> 6) as i64;
    let target = ((pc as i64)+delta*4) as! u64;
    var dest: u64 = 0;
    if target >= head.start && target < head.limit {
        dest = head.copy+(target-head.start);
    } else if target >= tail.start && target < tail.limit {
        dest = tail.copy+(target-tail.start);
    } else { return; }
    let branch, fits = knix_arm64_user::encode_branch_rel26(pc,dest);
    if fits { knix_arm64_user::write_le32(code,offset,branch|(word&0x80000000)); }
}

fn protect_text(image: const u8[:], bias: u64, va: u64, len: u64, stub: u64, helper_base: u64,
                copy_va: u64, tail: CodeTail&, head: CodeTail&, helpers: u8[>..]&, wide: knix_wide::Builder&, mixed: CodeTail[>..]&) -> bool {
    let first, last = text_bounds(image,bias,va,len);
    var start = va;
    var end = va+len;
    if last > first {
        start = align_down(first,PAGE_SIZE);
        end = align_down(last,PAGE_SIZE);
        // A zero-filled end of segment needs no tail relocation. Include
        // every padding word in the ordinary executable validation pass.
        if last > end && va+len-end == PAGE_SIZE {
            var fill_bytes: u8[>..] = [];
            fill_bytes.resize((va+len-last) as i64,0);
            let _ = knix_darwin_rt::knix_darwin_read_mem(fill_bytes[0],last,va+len-last);
            var zeros = true;
            for byte in fill_bytes { if byte != 0 { zeros = false; break; } }
            if zeros { end = va+len; }
        }
        if knix_darwin_rt::sys_mprotect(va,len,knix_darwin_rt::PROT_READ) != 0 { return false; }
    }
    var buf: u8[>..] = [];
    // The two copies can call each other. Plan the head address before
    // emitting the tail. Neither copy is entered until both are validated.
    let has_head = helper_base != stub && first > start && start < end;
    let head_dest = copy_va+2*PAGE_SIZE;
    let planned = if has_head { CodeTail {first,start+PAGE_SIZE,head_dest+(first-start)} } else { CodeTail {} };
    if last > end && !fragment(max(first,end),last,copy_va,stub,helper_base,tail,helpers,wide,planned,CodeTail {}) { return false; }
    if has_head {
        if !fragment(first,start+PAGE_SIZE,head_dest,stub,helper_base,head,helpers,wide,CodeTail {},tail) { return false; }
        start += PAGE_SIZE;
    }
    if start == end { return true; }
    let size = end-start;
    buf.resize(size as i64,0);
    let _ = knix_darwin_rt::knix_darwin_read_mem(buf[0],start,size);
    let skip = if first > start { (first-start) as i64 } else { 0 };
    lower_optional_cpu_ops(buf[skip..]);
    if helper_base != stub {
        var pos: i64 = 0;
        for page in buf.len/(PAGE_SIZE as i64) {
            let offset = page*(PAGE_SIZE as i64);
            var shadow = false;
            for j in (PAGE_SIZE as i64)/4 {
                let at = offset+4*j;
                let word = knix_arm64_user::read_le32(buf[..],at);
                if (word&0x7c000000)==0x14000000 {
                    link_fragment(buf[..],at,start+(at as u64),word,head,tail);
                }
                if knix_arm64_user::classify_insn(word) == .Forbidden {
                    shadow = true;
                    break;
                }
            }
            if !shadow { continue; }
            if mixed.len >= 4 { return false; }
            if offset > pos && !install_text(buf[pos..offset],start+(pos as u64),stub,helper_base,helpers,wide) { return false; }
            let original = start+(offset as u64);
            let dest = copy_va+(4+2*(mixed.len as u64))*PAGE_SIZE;
            var part = CodeTail {};
            if knix_darwin_rt::sys_mprotect(original,PAGE_SIZE,knix_darwin_rt::PROT_READ) != 0 ||
               !fragment(original,original+PAGE_SIZE,dest,stub,helper_base,part,helpers,wide,head,tail,true) { return false; }
            mixed.push(part);
            pos = offset+(PAGE_SIZE as i64);
        }
        return pos == buf.len || install_text(buf[pos..],start+(pos as u64),stub,helper_base,helpers,wide);
    }
    // Main programs and ELF interpreters do not go through the shared
    // library page scan above. Ignore the ELF header before the first
    // instruction, even if its data looks like a branch.
    link_fragments(buf[skip..],start+(skip as u64),head,tail);
    return install_text(buf[..],start,stub,helper_base,helpers,wide,skip);
}

fn install_text(buf: u8[:], start: u64, stub: u64, helper_base: u64, helpers: u8[>..]&, wide: knix_wide::Builder&, skip: i64 = 0) -> bool {
    let size = buf.len as u64;
    if skip < 0 || skip > buf.len || (skip & 3) != 0 || (start & 3) != 0 { return false; }
    let _, ok = knix_arm64_user::validate_and_patch_segment(buf[..],start,stub);
    if !ok || !patch_virtual_register(buf[skip..],start+(skip as u64),helper_base,helpers,wide) { return false; }
    if knix_darwin_rt::sys_mprotect(start,size,WRITE_PAGE) != 0 { return false; }
    let _ = knix_darwin_rt::knix_darwin_write_mem(start,buf[0],size);
    if knix_darwin_rt::sys_mprotect(start,size,EXEC_PAGE) != 0 { return false; }
    knix_darwin_rt::sys_icache_invalidate(start,size);
    return true;
}

fn install_helpers(stub_va: u64, helpers: u8[:]) -> bool {
    if helpers.len > 0 {
        let pool = stub_va + 2*PAGE_SIZE;
        let _, valid = knix_arm64_user::validate_and_patch_segment(helpers,pool,0);
        if !valid { return false; }
        if knix_darwin_rt::sys_mprotect(stub_va+PAGE_SIZE,PAGE_SIZE*3,WRITE_PAGE) != 0 { return false; }
        let _ = knix_darwin_rt::knix_darwin_write_mem(pool,helpers[0],helpers.len as u64);
        if knix_darwin_rt::sys_mprotect(pool,PAGE_SIZE*2,EXEC_PAGE) != 0 { return false; }
        knix_darwin_rt::sys_icache_invalidate(pool,PAGE_SIZE*2);
    }
    return true;
}

let LIB_EXTRA: u64 = 12*PAGE_SIZE+knix_wide::RESERVE+(knix_wide::BANK as u64);

// The initial file-backed RX mapping for a DSO can include the entire
// file. Preserve its original layout for relocations and subsequent remaps.
fn map_library(regs: knix_darwin_rt::DarwinRegs&, image: const u8[:], va: u64, len: u64, stub: u64, adjacent: bool) -> bool {
    // A linker may map file page zero more than once, with different
    // virtual addresses for the header, text and writable segments.
    let phoff = knix_elf::le64(image,32);
    let count = knix_elf::le16(image,56) as i64;
    if knix_elf::le16(image,54) != 56 || phoff > len || (count as u64)*56 > len-phoff { return false; }
    var bias = va;
    var hits: i64 = 0;
    for i in count {
        let h = (phoff as i64) + i*56;
        if knix_elf::le32(image,h) != 1 || (knix_elf::le32(image,h+4) & 1) == 0 { continue; }
        let offset = knix_elf::le64(image,h+8);
        let address = knix_elf::le64(image,h+16);
        if offset >= PAGE_SIZE || offset != (address & (PAGE_SIZE-1)) { continue; }
        if address < offset || address-offset > va || knix_elf::le64(image,h+32) > len-offset { return false; }
        bias = va-(address-offset);
        hits += 1;
    }
    if hits != 1 { return false; }
    return map_code(regs,image,va,len,stub,adjacent,bias,true);
}

// A split ELF maps the executable segment at a nonzero file offset.
// In this case no ELF header is present and every mapped word must
// pass ordinary validation, including padding at both ends.
fn map_code(regs: knix_darwin_rt::DarwinRegs&, image: const u8[:], va: u64, len: u64, stub: u64,
            adjacent: bool, bias: u64, elf: bool) -> bool {
    let pending = !adjacent && regs.pending_start != 0 && va >= regs.pending_start && va+len <= regs.pending_end;
    let extra = if adjacent { va+len } else if pending { regs.pending_end } else { knix_darwin_rt::sys_mmap(va+len,LIB_EXTRA,knix_darwin_rt::PROT_NONE,
        knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON,-1,0) };
    if extra == knix_darwin_rt::MAP_FAILED { return false; }
    var accepted = false;
    defer { if !accepted && !adjacent && !pending { let _ = knix_darwin_rt::sys_munmap(extra,LIB_EXTRA); } }
    var tail = CodeTail {};
    var helpers: u8[>..] = [];
    var compact = knix_wide::Builder { base:min(va,extra) };
    if regs.wide[0] != 0 {
        compact.cell = regs.wide[0];
        compact.low = extra+12*PAGE_SIZE;
    }
    var head = CodeTail {};
    var map = knix_wide::Map {};
    var mixed: CodeTail[>..] = [];
    if elf {
        if !protect_text(image,bias,va,len,stub,extra,extra,tail,head,helpers,compact,mixed) { return false; }
    } else {
        var buf: u8[>..] = [];
        buf.append(image);
        lower_optional_cpu_ops(buf[..]);
        if !install_text(buf[..],va,stub,extra,helpers,compact) { return false; }
    }
    // Split images without helper sites have no persistent metadata.
    // Leave an existing pending reservation to its normal owner.
    if !elf && compact.before.len == 0 && compact.order.len == 0 { return true; }
    var fragments = (4+2*(mixed.len as u64))*PAGE_SIZE;
    if compact.before.len > 0 {
        if !install_pool(compact.low,compact.before[..]) { return false; }
        fragments = 12*PAGE_SIZE+align_down((compact.before.len as u64)+PAGE_SIZE-1,PAGE_SIZE);
    }
    if !knix_wide::install(compact,extra+fragments,map) { return false; }
    for i in regs.libraries.len {
        if regs.libraries[i] != 0 { continue; }
        let idx = 6+i*3;
        let used = fragments + (if map.count == 0 { 0 } else {
            map.pool-map.table+align_down(map.count*32+PAGE_SIZE-1,PAGE_SIZE)
        });
        if used < LIB_EXTRA && knix_darwin_rt::sys_munmap(extra+used,LIB_EXTRA-used) != 0 { return false; }
        if pending { regs.pending_start = 0; regs.pending_end = 0; }
        for j in mixed.len {
            let slot = 774+i*12+j*3;
            regs.tails[slot] = mixed[j].start;
            regs.tails[slot+1] = mixed[j].limit;
            regs.tails[slot+2] = mixed[j].copy;
        }
        regs.library_lengths[i] = used;
        regs.libraries[i] = extra;
        regs.maps[3+i*3] = map.table;
        regs.maps[4+i*3] = map.count;
        regs.maps[5+i*3] = map.pool;
        regs.tails[idx] = tail.start;
        regs.tails[idx+1] = tail.limit;
        regs.tails[idx+2] = tail.copy;
        let prefix = 390+i*3;
        regs.tails[prefix] = head.start;
        regs.tails[prefix+1] = head.limit;
        regs.tails[prefix+2] = head.copy;
        regs.library_bases[i] = va;
        accepted = true;
        return true;
    }
    return false;
}

fn release_pending(regs: knix_darwin_rt::DarwinRegs&) {
    if regs.pending_end != 0 {
        let _ = knix_darwin_rt::sys_munmap(regs.pending_end,LIB_EXTRA);
        regs.pending_start = 0;
        regs.pending_end = 0;
    }
}

fn drop_libraries(regs: knix_darwin_rt::DarwinRegs&, start: u64, end: u64) {
    if start <= regs.pending_start && end >= regs.pending_end { release_pending(regs); }
    for i in regs.libraries.len {
        if regs.libraries[i] == 0 { continue; }
        let idx = 6+i*3;
        let base = regs.library_bases[i];
        if (base >= start && base < end) || (regs.tails[idx] >= start && regs.tails[idx] < end) {
            let _ = knix_darwin_rt::sys_munmap(regs.libraries[i],regs.library_lengths[i]);
            for j in 3 { regs.maps[3+i*3+j] = 0; }
            regs.libraries[i] = 0;
            for j in 12 { regs.tails[774+i*12+j] = 0; }
            for j in 3 { regs.tails[390+i*3+j] = 0; }
            regs.tails[idx] = 0;
            regs.tails[idx+1] = 0;
            regs.tails[idx+2] = 0;
        }
    }
}

// Headerless RX segments (including generated shaders) have no ELF tails.
// Keep their exact-PC maps separate from the fixed DSO metadata. The first
// three words match the signal handler's table/count/pool layout.
struct Segment {
    table: u64, count: u64, pool: u64,
    start: u64, end: u64, size: u64,
}
struct Segments {
    entries: Segment[>..] = [],
}
extern fn knix_darwin_segment_address(first: const Segment&) -> u64;

fn publish(regs: knix_darwin_rt::DarwinRegs&, segments: const Segments&) {
    regs.segment_count = segments.entries.len as u64;
    regs.segment_maps = if segments.entries.len == 0 { 0 } else {
        knix_darwin_segment_address(segments.entries[0])
    };
}

fn drop_segments(regs: knix_darwin_rt::DarwinRegs&, segments: Segments&, start: u64, end: u64) {
    var i: i64 = 0;
    while i < segments.entries.len {
        let entry = segments.entries[i];
        if start <= entry.start && end >= entry.end {
            let _ = knix_darwin_rt::sys_munmap(entry.table,entry.size);
            segments.entries[i] = segments.entries[segments.entries.len-1];
            segments.entries.pop();
        } else { i += 1; }
    }
    publish(regs,segments);
}

// One map per host page permits partial replacement and unmapping without
// invalidating sites in a neighbouring page. Only publish after all words
// have passed validation. No writable executable pages or external branches.
fn prepare_pages(regs: knix_darwin_rt::DarwinRegs&, segments: Segments&,
                 buf: u8[:], base: u64, stub: u64) -> bool {
    let _, valid = knix_arm64_user::validate_and_patch_segment(buf,base,stub);
    if !valid { return false; }
    let end = base+(buf.len as u64);
    var prepared = Segments {};
    defer {
        for entry in prepared.entries {
            let _ = knix_darwin_rt::sys_munmap(entry.table,entry.size);
        }
    }
    for page in buf.len/(PAGE_SIZE as i64) {
        let off = page*(PAGE_SIZE as i64);
        let va = base+(off as u64);
        var wide = knix_wide::Builder {base:va,cell:regs.wide[0]};
        var helpers: u8[>..] = [];
        if !patch_virtual_register(buf[off..off+(PAGE_SIZE as i64)],va,stub,helpers,wide) { return false; }
        if wide.order.len == 0 { continue; }
        let count = wide.order.len as u64;
        let size = align_down(count*16+PAGE_SIZE-1,PAGE_SIZE)+align_down(count*32+PAGE_SIZE-1,PAGE_SIZE);
        let table = knix_darwin_rt::sys_mmap(0,size,knix_darwin_rt::PROT_NONE,
            knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON,-1,0);
        if table == knix_darwin_rt::MAP_FAILED { return false; }
        var map = knix_wide::Map {};
        if !knix_wide::install(wide,table,map) {
            let _ = knix_darwin_rt::sys_munmap(table,size);
            return false;
        }
        prepared.entries.push(Segment {table,count,map.pool,va,va+PAGE_SIZE,size});
    }
    drop_segments(regs,segments,base,end);
    for entry in prepared.entries { segments.entries.push(entry); }
    prepared.entries.clear();
    publish(regs,segments);
    return true;
}
