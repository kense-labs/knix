import std;
import platform.darwin_runtime;
import shim.aarch64.user_mode;

namespace knix_wide;

// Large programs need more than the small leaf helper pool and can exceed
// the reach of B imm26. A reserved guest trap dispatches by *exact* source
// PC to a fixed-size instruction slot. Slots never execute host code.
let CAPACITY: i64 = 524288;
let BANK: i64 = 8*1024*1024;
let RESERVE: u64 = 24*1024*1024;
let PAGE: u64 = knix_darwin_rt::PAGE_SIZE;
let ENTER: u32 = 0xd4296c00;
let LEAVE: u32 = 0xd4296c20;
let TAKEN: u32 = 0xd4296c40;
struct Map {
    table: u64 = 0, count: u64 = 0, pool: u64 = 0, cell: u64 = 0,
}
struct Relay {
    start: u64 = 0, limit: u64 = 0,
    code: u8[>..] = [],
}
root struct Builder {
    left: Relay = Relay {}, right: Relay = Relay {},
    base: u64 = 0,
    cell: u64 = 0,
    low: u64 = 0, high: u64 = 0,
    before: u8[>..] = [], after: u8[>..] = [],
    order: u64[>..] = [],
    slots: u8[>..] = [],
    operands: u64[>..] = [],
}
fn bind(regs: knix_darwin_rt::DarwinRegs&, map: Map) {
    regs.maps[0] = map.table;
    regs.maps[1] = map.count;
    regs.maps[2] = map.pool;
    for i in 0..9 { regs.wide[i] = 0; }
    regs.wide[0] = map.cell;
}
fn put64(buf: u8[:], offset: i64, n: u64) {
    knix_arm64_user::write_le32(buf,offset,n as! u32);
    knix_arm64_user::write_le32(buf,offset+4,(n>>32) as u32);
}

// An indirect jump cannot return to LEAVE to restore a scratch GPR.
// Reserve descriptors outside registers 9..13. Only registered source PCs
// can dispatch these transfers. The corresponding slot is never executed.
fn append_indirect(b: Builder&, pc: u64, link: bool) -> bool {
    if b.base == 0 || pc < b.base || pc-b.base > 0xffffffff || b.order.len >= CAPACITY { return false; }
    b.order.push(((pc-b.base)<<32) | (b.order.len as u64));
    b.operands.push(if link { 33 } else { 32 });
    b.slots.resize(b.slots.len+32,0);
    return true;
}

fn append_site(b: Builder&, pc: u64, w: u32, fields: u32, scratch: u32) -> bool {
    if b.base == 0 || pc < b.base || pc-b.base > 0xffffffff ||
       b.order.len >= CAPACITY || scratch < 9 || scratch > 13 { return false; }
    var words: u8[32] = [0;32];
    var op = w ^ ((scratch ^ 18)*fields);
    var delta: i64 = 0;
    let cb = (w & 0x7e000000) == 0x34000000;
    let tb = (w & 0x7e000000) == 0x36000000;
    if cb || tb {
        delta = if cb { ((w<<8) as! i32)>>13 } else { ((w<<13) as! i32)>>18 };
        op = (op & (if cb {0xff00001f} else {0xfff8001f})) | (2<<5);
    }
    // ADR and ADRP compute the original Linux PC, never the slot's PC.
    if (w & 0x1f000000) == 0x10000000 {
        let imm = (((w>>5)&0x7ffff)<<2) | ((w>>29)&3);
        let displacement = (((imm<<11) as! i32)>>11) as i64;
        let value = (if (w & 0x80000000) != 0 {
            ((pc & ~4095) as i64) + displacement*4096
        } else { (pc as i64) + displacement }) as! u64;
        for i in 4 {
            let bits = ((value>>(16*i)) & 65535) as u32;
            let mov: u32 = if i == 0 { 0xd2800000 } else { 0xf2800000 };
            knix_arm64_user::write_le32(words[..],i*4,mov | ((i as u32)<<21) | (bits<<5) | scratch);
        }
    } else {
        for i in 3 { knix_arm64_user::write_le32(words[..],i*4,0xd503201f); }
        knix_arm64_user::write_le32(words[..],12,op);
    }
    for i in 4 {
        if knix_arm64_user::classify_insn(knix_arm64_user::read_le32(words[..],i*4)) != .Safe { return false; }
    }
    knix_arm64_user::write_le32(words[..],16,LEAVE);
    if cb || tb { knix_arm64_user::write_le32(words[..],20,TAKEN); }
    b.order.push(((pc-b.base)<<32) | (b.order.len as u64));
    b.operands.push((((delta*4) as! u32) as u64)<<32 | scratch);
    b.slots.append(words[..]);
    return true;
}

fn install(b: Builder&, table: u64, map: Map&) -> bool {
    if b.order.len == 0 { return true; }
    sort(b.order[..]);
    let count = b.order.len;
    let bytes = (((count*16) as u64)+PAGE-1) & ~(PAGE-1);
    let text = (((count*32) as u64)+PAGE-1) & ~(PAGE-1);
    let pool = table+bytes;
    if bytes+text > RESERVE { return false; }
    let rw = knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE;
    if knix_darwin_rt::sys_mprotect(table,bytes+text,rw) != 0 { return false; }
    var data: u8[>..] = [];
    var code: u8[>..] = [];
    data.resize(count*16,0);
    for i in count {
        let pos = (b.order[i]&0xffffffff) as i64;
        if i>0 && (b.order[i-1]>>32) == (b.order[i]>>32) { return false; }
        put64(data[..],16*i,b.base+(b.order[i]>>32));
        put64(data[..],16*i+8,b.operands[pos]);
        code.append(b.slots[pos*32..pos*32+32]);
    }
    let _ = knix_darwin_rt::knix_darwin_write_mem(table,data[0],data.len as u64);
    let _ = knix_darwin_rt::knix_darwin_write_mem(pool,code[0],code.len as u64);
    if knix_darwin_rt::sys_mprotect(table,bytes,knix_darwin_rt::PROT_READ) != 0 ||
       knix_darwin_rt::sys_mprotect(pool,text,knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_EXEC) != 0 { return false; }
    knix_darwin_rt::sys_icache_invalidate(pool,text);
    map = Map { table, count as u64, pool, 0 };
    return true;
}
