import shim.linux_netlink;
import application.pod_net;
import application.worker_proto;
import application.darwin_program;
import std;
import os;
import application.darwin_fs;
import application.darwin_anonymous;
import application.darwin_domains;
import application.darwin_text;
import application.darwin_threads;
import application.darwin_events;
import application.darwin_notify;
import application.darwin_video;
import application.darwin_netlink;
import domain.resources.event_counters;
import application.darwin_rights;
import application.darwin_wide;
import application.identity_calls;
import application.resource_limit_calls;
import domain.execution.address_space;
import domain.execution.image_mappings;
import domain.execution.shared_views;
import domain.execution.pid_namespace;
import domain.execution.signal_mask;
import domain.policy.credentials;
import domain.policy.user_namespace;
import domain.policy.syscall_filter;
import domain.policy.grants;
import domain.policy.net_policy;
import domain.policy.ssh_agent;
import domain.resources.virtual_files;
import domain.resources.ro_mounts;
import platform.darwin_runtime;
import shim.aarch64.user_mode;
import shim.elf64;

namespace knix_darwin_run;

// Darwin loads the program in-process, independently of the portable worker blob.
// Bound the main ELF separately from stdin, shared files and the interpreter.
let PROGRAM_LIMIT: i64 = 512 * 1024 * 1024;
let PAGE_SIZE: u64 = knix_darwin_rt::PAGE_SIZE; // 16384
let ALIGN64K: u64 = 65536;
let GUEST_STACK_SIZE: u64 = 2 * 1024 * 1024;
let ALT_STACK_SIZE: u64 = 65536;

// Linux AArch64 errno constants (negative return values)
let EPERM: i64 = -1;
let ENOENT: i64 = -2;
let ESRCH: i64 = -3;
let EINTR: i64 = -4;
let EIO: i64 = -5;
let EBADF: i64 = -9;
let ECHILD: i64 = -10;
let EAGAIN: i64 = -11;
let ENOMEM: i64 = -12;
let EACCES: i64 = -13;
let EFAULT: i64 = -14;
let EEXIST: i64 = -17;
let ENOTDIR: i64 = -20;
let EISDIR: i64 = -21;
let EINVAL: i64 = -22;
let EMFILE: i64 = -24;
let ENOTTY: i64 = -25;
let EFBIG: i64 = -27;
let ENOSPC: i64 = -28;
let ESPIPE: i64 = -29;
let EROFS: i64 = -30;
let EPIPE: i64 = -32;
let ERANGE: i64 = -34;
let ENOSYS: i64 = -38;
let ENOTSOCK: i64 = -88;
let EOPNOTSUPP: i64 = -95;
let EAFNOSUPPORT: i64 = -97;
let ENETUNREACH: i64 = -101;
let ENOTCONN: i64 = -107;

fn report(msg: const u8[:]) {
    write_stderr("knix: ");
    write_stderr(msg);
    write_stderr("\n");
}

fn align_down(v: u64, a: u64) -> u64 { return v & ~(a - 1); }
fn align_up(v: u64, a: u64) -> u64 { return (v + a - 1) & ~(a - 1); }
fn fd_arg(raw: u64) -> i64 { return (raw & 0xffffffff) as! i32; }

fn read_le16(b: const u8[:], off: i64) -> u16 {
    return b[off] | ((b[off + 1] as u16) << 8);
}

fn read_le32(b: const u8[:], off: i64) -> u32 {
    return b[off] | ((b[off + 1] as u32) << 8) |
           ((b[off + 2] as u32) << 16) | ((b[off + 3] as u32) << 24);
}

fn read_le64(b: const u8[:], off: i64) -> u64 {
    return read_le32(b, off) | ((read_le32(b, off + 4) as u64) << 32);
}

// Non-PIE static startup can dereference the link-time address of the
// IFUNC table before the first syscall. Only inspect allocated ELF64 RELA
// records. Section headers are optional, never infer pointers from data.
fn fixed_ifunc_table(image: const u8[:]) -> bool {
    if image.len < 64 || read_le16(image,58) != 64 { return false; }
    let table = read_le64(image,40);
    let count = read_le16(image,60) as i64;
    let size = image.len as u64;
    if table == 0 || table > size || (count as u64) > (size-table)/64 { return false; }
    var budget = size / 24;
    for i in count {
        let sh = (table as i64)+64*i;
        if read_le32(image,sh+4) != 4 || (read_le64(image,sh+8)&2) == 0 ||
           read_le64(image,sh+56) != 24 { continue; }
        let off = read_le64(image,sh+24);
        let len = read_le64(image,sh+32);
        if off > size || len > size-off || len%24 != 0 { continue; }
        // Overlapping sections must not cause unbounded repeated work.
        if len/24 > budget { return false; }
        budget -= len/24;
        let entries = (len/24) as i64;
        for j in entries {
            if read_le32(image,(off as i64)+24*j+8) == 1032 { return true; }
        }
    }
    return false;
}

root struct LoadedImage {
    fixed_ifunc: bool = false,
    wide: knix_wide::Map = knix_wide::Map {},
    tail: knix_darwin_text::CodeTail = knix_darwin_text::CodeTail {},
    text_start: u64 = 0,
    text_end: u64 = 0,
    entry: u64 = 0,
    load_bias: u64 = 0,
    phdr_va: u64 = 0,
    phent: u64 = 56,
    phnum: u64 = 0,
    brk_start: u64 = 0,
    interp_path: u8[>..] = [],
    stub_va: u64 = 0,
    reserve_base: u64 = 0,
    reserve_len: u64 = 0,
}

fn unmap_loaded_image(img: LoadedImage&) {
    if img.reserve_base != 0 && img.reserve_len != 0 {
        let _ = knix_darwin_rt::sys_munmap(img.reserve_base, img.reserve_len);
    }
    img.reserve_base = 0;
    img.reserve_len = 0;
    img.entry = 0;
    img.stub_va = 0;
    img.interp_path.clear();
}

// PT_LOAD segments, patched text and interpreter names have independent
// storage on return. Release the input and validation scratch before the
// guest forks, including when the candidate ELF was rejected.
fn load_owned_elf(image: u8[>..]&, out: LoadedImage&) -> bool {
    let loaded = load_elf_into_process(image[..], out);
    let large = image.len > knix_execution::MAX_IMAGE_BYTES;
    image.clear();
    if large { let _ = trim_memory(); }
    return loaded;
}

fn needs_wide_image(span: u64, dynamic: bool) -> bool
    ensures wide_required: result == (span > 67108864 || (dynamic && span > 1048576))
{
    return span > 64*1024*1024 || (dynamic && span > 1024*1024);
}

// Reserve a 64 KiB-aligned high-VA region via XNU mmap, map all PT_LOAD segments,
// validate & patch every executable segment with `knix_arm64_user::validate_and_patch_segment`,
// enforce strict W^X, and invalidate icache.
fn load_elf_into_process(image: const u8[:], out: LoadedImage&) -> bool {
    out.wide = knix_wide::Map {};
    out.tail = knix_darwin_text::CodeTail {};
    out.entry = 0; out.load_bias = 0; out.phdr_va = 0; out.phent = 56; out.phnum = 0; out.brk_start = 0; out.stub_va = 0;
    out.interp_path.clear();
    out.fixed_ifunc = false;
    if image.len < 64 || image[..4] != "\x7fELF" { return false; }
    if image[4] != 2 || image[5] != 1 || image[6] != 1 { return false; } // ELF64 LE
    let etype = read_le16(image, 16);
    let machine = read_le16(image, 18);
    if (etype != 2 && etype != 3) || machine != knix_elf::AARCH64 { return false; }
    let e_entry = read_le64(image, 24);
    let e_phoff = read_le64(image, 32);
    let e_phentsize = read_le16(image, 54) as u64;
    let e_phnum = read_le16(image, 56) as i64;
    if e_phentsize != 56 || e_phnum <= 0 || e_phnum > 128 { return false; }
    if e_phoff > (image.len as u64) || (e_phnum as u64)*56 > (image.len as u64)-e_phoff { return false; }

    var min_vaddr: u64 = 0xffffffffffffffff;
    var max_vaddr: u64 = 0;
    var load_count: i64 = 0;
    var entry_in_text = false;
    for i in e_phnum {
        let ph = (e_phoff as i64) + i * 56;
        let ptype = read_le32(image, ph);
        if ptype == 3 { // PT_INTERP
            let off = read_le64(image, ph + 8) as i64;
            let sz = read_le64(image, ph + 32) as i64;
            if out.interp_path.len > 0 || sz <= 1 || off < 0 || off > image.len ||
               sz > image.len-off || image[off + sz - 1] != 0 { return false; }
            for j in sz-1 { if image[off+j] == 0 { return false; } }
            out.interp_path.append(image[off..(off + sz - 1)]);
        }
        if ptype != 1 { continue; } // PT_LOAD
        let vaddr = read_le64(image, ph + 16);
        let filesz = read_le64(image, ph + 32);
        let memsz = read_le64(image, ph + 40);
        let off = read_le64(image, ph + 8);
        if filesz > memsz || off > (image.len as u64) || filesz > (image.len as u64)-off { return false; }
        if vaddr >= 0x1000000000000 || memsz > 0x1000000000000-vaddr { return false; }
        if memsz == 0 { continue; }
        if (read_le32(image,ph+4) & 1) != 0 && e_entry >= vaddr && e_entry-vaddr < filesz {
            entry_in_text = true;
        }
        let lo = align_down(vaddr, ALIGN64K);
        let hi = align_up(vaddr + memsz, PAGE_SIZE);
        if lo < min_vaddr { min_vaddr = lo; }
        if hi > max_vaddr { max_vaddr = hi; }
        load_count += 1;
    }
    if !entry_in_text || (e_entry & 3) != 0 || load_count == 0 || max_vaddr <= min_vaddr { return false; }

    // Reserve [syscall stub, x18 cell, helpers][image][RX tail] + alignment slack.
    let span = align_up(max_vaddr - min_vaddr, ALIGN64K);
    if span > (PROGRAM_LIMIT as u64) { return false; }
    var wide = knix_wide::Builder {};
    var head = knix_darwin_text::CodeTail {};
    // Dynamically linked programs may load DSOs using x18 even when the
    // executable reserves it. ADR's signed reach is only one MiB.
    var large = needs_wide_image(span,out.interp_path.len > 0);
    // An indirect x18 branch needs a signal descriptor even in a small
    // executable: no other Linux register can be borrowed across the jump.
    if !large {
        for i in e_phnum {
            let ph = (e_phoff as i64) + i * 56;
            if read_le32(image,ph) != 1 || (read_le32(image,ph+4) & 1) == 0 { continue; }
            let off = read_le64(image,ph+8) as i64;
            let words = (read_le64(image,ph+32) / 4) as i64;
            for j in words {
                let pc = off+j*4;
                if image[pc+3] == 0xd6 && knix_darwin_text::indirect_x18(read_le32(image,pc)) {
                    large = true;
                    break;
                }
            }
            if large { break; }
        }
    }
    let bank: u64 = if large { knix_wide::BANK as u64 } else { 0 };
    let total_reserve = 2*bank + span + ALIGN64K * 2 + 2*PAGE_SIZE + (if large { knix_wide::RESERVE } else { 0 });
    let raw = knix_darwin_rt::sys_mmap(0, total_reserve, knix_darwin_rt::PROT_NONE,
        knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON, -1, 0);
    if raw == knix_darwin_rt::MAP_FAILED { return false; }
    var loaded = false;
    defer { if !loaded { let _ = knix_darwin_rt::sys_munmap(raw,total_reserve); } }
    let stub_va = align_up(raw, ALIGN64K)+bank;
    let base_va = stub_va + ALIGN64K;
    if large {
        wide.base = base_va;
        wide.cell = stub_va+PAGE_SIZE;
        wide.low = stub_va-bank;
        wide.high = base_va+span+2*PAGE_SIZE;
    }
    if base_va < min_vaddr || e_entry < min_vaddr || e_entry >= max_vaddr { return false; }
    let load_bias = base_va - min_vaddr;
    if etype == 2 && load_bias != 0 && out.interp_path.len == 0 && fixed_ifunc_table(image) {
        out.fixed_ifunc = true;
        return false;
    }

    // Map & populate fast syscall trampoline stub page (W^X: RW -> write -> RX).
    let sm = knix_darwin_rt::sys_mmap(stub_va, PAGE_SIZE,
        knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE,
        knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON | knix_darwin_rt::MAP_FIXED, -1, 0);
    if sm != stub_va { return false; }
    knix_darwin_rt::write_fast_syscall_stub(stub_va);
    if knix_darwin_rt::sys_mprotect(stub_va, PAGE_SIZE,
        knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_EXEC) != 0 { return false; }
    knix_darwin_rt::sys_icache_invalidate(stub_va, PAGE_SIZE);

    // Map each PT_LOAD segment RW first, copy bytes, then SFI-validate + apply final W^X protections.
    var seg_starts: u64[>..] = [];
    var seg_lens: u64[>..] = [];
    var seg_prots: i32[>..] = [];

    for i in e_phnum {
        let ph = (e_phoff as i64) + i * 56;
        if read_le32(image, ph) != 1 { continue; }
        let pflags = read_le32(image, ph + 4);
        let off = read_le64(image, ph + 8);
        let vaddr = read_le64(image, ph + 16);
        let filesz = read_le64(image, ph + 32);
        let memsz = read_le64(image, ph + 40);
        if memsz == 0 { continue; }
        // Reject W+X segments (strict W^X).
        if (pflags & 2) != 0 && (pflags & 1) != 0 { return false; }

        let target_va = vaddr + load_bias;
        if (pflags&1)!=0 && e_entry+load_bias >= target_va && e_entry+load_bias < target_va+filesz {
            out.text_start = target_va;
            out.text_end = target_va+filesz;
        }
        let map_start = align_down(target_va, PAGE_SIZE);
        let map_end = align_up(target_va + memsz, PAGE_SIZE);
        let map_len = map_end - map_start;

        // Check if this page range overlaps an earlier segment (4 KiB-aligned ELFs on 16 KiB host).
        var already_mapped = false;
        for k in seg_starts.len {
            let s0 = seg_starts[k];
            let s1 = s0 + seg_lens[k];
            if map_start < s1 && s0 < map_end {
                // Only reuse a fully mapped range. Never copy into an
                // uncommitted suffix or change permissions under earlier text.
                if map_start < s0 || map_end > s1 { return false; }
                already_mapped = true;
                // Fail closed if an RW segment shares a 16 KiB page with an RX segment!
                let prev_x = (seg_prots[k] & knix_darwin_rt::PROT_EXEC) != 0;
                let prev_w = (seg_prots[k] & knix_darwin_rt::PROT_WRITE) != 0;
                let cur_x = (pflags & 1) != 0;
                let cur_w = (pflags & 2) != 0;
                if (prev_x && cur_w) || (prev_w && cur_x) { return false; }
            }
        }
        if !already_mapped {
            let mp = knix_darwin_rt::sys_mmap(map_start, map_len,
                knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE,
                knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON | knix_darwin_rt::MAP_FIXED, -1, 0);
            if mp != map_start { return false; }
        }
        if filesz > 0 {
            let _ = knix_darwin_rt::knix_darwin_write_mem(target_va, image[off as i64], filesz);
        }
        if e_phoff >= off && e_phoff + (e_phnum as u64) * 56 <= off + filesz {
            out.phdr_va = target_va + (e_phoff - off);
        }
        var prot: i32 = 0;
        if (pflags & 4) != 0 { prot |= knix_darwin_rt::PROT_READ; }
        if (pflags & 2) != 0 { prot |= knix_darwin_rt::PROT_WRITE; }
        if (pflags & 1) != 0 { prot |= knix_darwin_rt::PROT_EXEC; }
        seg_starts.push(map_start);
        seg_lens.push(map_len);
        seg_prots.push(prot);
    }

    // Reserve only full unused pages between PT_LOAD mappings, independent
    // of header order. Never place code in ELF data or file-backed padding.
    if large && out.text_start != 0 {
        let start = align_down(out.text_start,PAGE_SIZE);
        let end = align_up(out.text_end,PAGE_SIZE);
        var lower = base_va;
        var upper = base_va+span;
        for i in seg_starts.len {
            let lo = seg_starts[i];
            let hi = lo+seg_lens[i];
            if lo < start { lower = max(lower,hi); }
            if hi > end { upper = min(upper,lo); }
        }
        if lower < start {
            wide.left.start = start-min(start-lower,1024*1024);
            wide.left.limit = start;
        }
        if upper > end {
            wide.right.start = end;
            wide.right.limit = min(upper,end+1024*1024);
        }
    }
    // Validate & patch all executable segments, then enforce final protections.
    var helpers: u8[>..] = [];
    for k in seg_starts.len {
        let va = seg_starts[k];
        let len = seg_lens[k];
        let prot = seg_prots[k];
        if (prot & knix_darwin_rt::PROT_EXEC) != 0 {
            var mixed: knix_darwin_text::CodeTail[>..] = [];
            if !knix_darwin_text::protect_text(image,load_bias,va,len,stub_va,stub_va,base_va+span,out.tail,head,helpers,wide,mixed) { return false; }
        } else if knix_darwin_rt::sys_mprotect(va,len,prot) != 0 { return false; }
    }

    if !knix_wide::install(wide,base_va+span+2*PAGE_SIZE+bank,out.wide) { return false; }
    if large {
        out.wide.cell = stub_va+PAGE_SIZE;
        if knix_darwin_rt::sys_mprotect(out.wide.cell,PAGE_SIZE,knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE) != 0 ||
           !knix_darwin_text::install_pool(wide.low,wide.before[..]) ||
           !knix_darwin_text::install_pool(wide.left.start,wide.left.code[..]) ||
           !knix_darwin_text::install_pool(wide.right.start,wide.right.code[..]) ||
           !knix_darwin_text::install_pool(wide.high,wide.after[..]) { return false; }
    }
    if !knix_darwin_text::install_helpers(stub_va,helpers[..]) { return false; }
    out.entry = e_entry + load_bias;
    out.load_bias = load_bias;
    out.phent = e_phentsize;
    out.phnum = e_phnum as u64;
    out.brk_start = align_up(max_vaddr + load_bias, PAGE_SIZE);
    out.stub_va = stub_va;
    out.reserve_base = raw;
    out.reserve_len = total_reserve;
    loaded = true;
    return true;
}

fn push_stack_bytes(sp: u64&, data: const u8[:]) -> u64 {
    sp -= data.len as u64;
    let _ = knix_darwin_rt::knix_darwin_write_mem(sp, data[0], data.len as u64);
    return sp;
}

fn push_stack_cstr(sp: u64&, data: const u8[:]) -> u64 {
    var tmp: u8[>..] = [];
    tmp.append(data);
    tmp.push(0);
    return push_stack_bytes(sp, tmp[..]);
}

fn push_stack_u64(sp: u64&, val: u64) {
    sp -= 8;
    var raw: u8[8] = [0; 8];
    knix_darwin_fs::put_le64(raw[..], 0, val);
    let _ = knix_darwin_rt::knix_darwin_write_mem(sp, raw[0], 8);
}

// Build a 16-byte-aligned Linux AArch64 initial stack directly in the mapped guest stack memory.
fn build_initial_stack(stack_top: u64, argv: u8[:][:], envp: const u8[:][:],
                       exec_img: const LoadedImage&, interp_base: u64,
                       creds: knix_policy::Credentials) -> u64 {
    var sp = stack_top;
    // 16 bytes AT_RANDOM entropy
    var rand16: u8[16] = [0; 16];
    let _ = knix_darwin_rt::sys_getentropy(rand16[0], 16);
    let rand_va = push_stack_bytes(sp, rand16[..]);
    let execfn_va = push_stack_cstr(sp, if argv.len > 0 { argv[0] } else { "/bin/prog" });

    var env_vas: u64[>..] = [];
    for e in envp { env_vas.push(push_stack_cstr(sp, e)); }
    var arg_vas: u64[>..] = [];
    for a in argv { arg_vas.push(push_stack_cstr(sp, a)); }

    sp = align_down(sp, 16);

    // Count words to push so final SP is 16-byte aligned:
    // 1 (argc) + arg_vas.len + 1 (NULL) + env_vas.len + 1 (NULL) + 14*2 (auxv pairs)
    let aux_pairs: i64 = 14;
    let total_words = 1 + arg_vas.len + 1 + env_vas.len + 1 + aux_pairs * 2;
    if (total_words & 1) != 0 { push_stack_u64(sp, 0); }

    // Auxiliary vector (pushed in reverse order)
    push_stack_u64(sp, 0); push_stack_u64(sp, 0);                             // AT_NULL
    push_stack_u64(sp, execfn_va); push_stack_u64(sp, 31);                    // AT_EXECFN
    push_stack_u64(sp, rand_va); push_stack_u64(sp, 25);                      // AT_RANDOM
    push_stack_u64(sp, 0); push_stack_u64(sp, 23);                            // AT_SECURE
    push_stack_u64(sp, 0); push_stack_u64(sp, 16);                            // AT_HWCAP
    push_stack_u64(sp, creds.group.effective); push_stack_u64(sp, 14);        // AT_EGID
    push_stack_u64(sp, creds.group.real); push_stack_u64(sp, 13);             // AT_GID
    push_stack_u64(sp, creds.user.effective); push_stack_u64(sp, 12);         // AT_EUID
    push_stack_u64(sp, creds.user.real); push_stack_u64(sp, 11);              // AT_UID
    push_stack_u64(sp, exec_img.entry); push_stack_u64(sp, 9);                // AT_ENTRY
    push_stack_u64(sp, interp_base); push_stack_u64(sp, 7);                   // AT_BASE
    push_stack_u64(sp, PAGE_SIZE); push_stack_u64(sp, 6);                     // AT_PAGESZ (16 KiB!)
    push_stack_u64(sp, exec_img.phnum); push_stack_u64(sp, 5);                // AT_PHNUM
    push_stack_u64(sp, exec_img.phent); push_stack_u64(sp, 4);                // AT_PHENT
    push_stack_u64(sp, exec_img.phdr_va); push_stack_u64(sp, 3);              // AT_PHDR

    // envp NULL terminator + pointers (reverse)
    push_stack_u64(sp, 0);
    var ei = env_vas.len - 1;
    while ei >= 0 { push_stack_u64(sp, env_vas[ei]); ei -= 1; }

    // argv NULL terminator + pointers (reverse)
    push_stack_u64(sp, 0);
    var ai = arg_vas.len - 1;
    while ai >= 0 { push_stack_u64(sp, arg_vas[ai]); ai -= 1; }

    // argc
    push_stack_u64(sp, argv.len as u64);
    return sp;
}

// A guest owns its IPC keys. Only anonymous data pages, never host system
// IPC ids, are inherited by a forked worker. One attachment per process.
struct Segment {
    id: i64 = 0,
    key: u64 = 0,
    owner: i32 = 0,
    base: u64 = 0,
    size: u64 = 0,
    attached: bool = false,
    removed: bool = false,
}

fn release_segment(segment: Segment&) -> i64 {
    if knix_darwin_rt::sys_munmap(segment.base,align_up(segment.size,PAGE_SIZE)) != 0 { return EINVAL; }
    segment = Segment {};
    return 0;
}

fn segment_call(st: GuestState&, nr: u64, arg: u64, size: u64, flags: u64) -> i64 {
    if nr == 194 {
        let key = arg & 0xffffffff;
        var empty: i64 = -1;
        for i in st.sysv_segments.len {
            let s: const Segment& = st.sysv_segments[i];
            if s.id == 0 { empty = i; continue; }
            if s.removed || key == 0 || key != s.key { continue; }
            if (flags & 0x600) == 0x600 { return EEXIST; }
            if s.owner != knix_darwin_rt::sys_getpid() { return EOPNOTSUPP; }
            if size > s.size { return EINVAL; }
            return s.id;
        }
        if key != 0 && (flags & 0x200) == 0 { return ENOENT; }
        if size == 0 || size > 1048576 { return EINVAL; }
        if empty < 0 { return ENOSPC; }
        if (flags & ~0x7ff) != 0 { return EOPNOTSUPP; }
        let addr = knix_darwin_rt::sys_mmap(0,align_up(size,PAGE_SIZE),knix_darwin_rt::PROT_NONE,
            knix_darwin_rt::MAP_SHARED | knix_darwin_rt::MAP_ANON,-1,0);
        if addr == knix_darwin_rt::MAP_FAILED { return ENOMEM; }
        st.last_segment += 1;
        st.sysv_segments[empty] = Segment { id: st.last_segment, key: key,
            owner: knix_darwin_rt::sys_getpid(), base: addr, size: size };
        return st.last_segment;
    }
    for i in st.sysv_segments.len {
        let s: Segment& = st.sysv_segments[i];
        if s.id == 0 { continue; }
        if nr == 197 {
            if arg != s.base || !s.attached { continue; }
            if s.removed || s.owner != knix_darwin_rt::sys_getpid() { return release_segment(s); }
            if knix_darwin_rt::sys_mprotect(s.base,align_up(s.size,PAGE_SIZE),knix_darwin_rt::PROT_NONE) != 0 { return EINVAL; }
            s.attached = false;
            return 0;
        }
        if s.id != fd_arg(arg) || s.removed { continue; }
        if s.owner != knix_darwin_rt::sys_getpid() { return EOPNOTSUPP; }
        if nr == 195 {
            if (size & 0xff) != 0 { return EOPNOTSUPP; }
            if !s.attached { return release_segment(s); }
            s.removed = true;
            return 0;
        }
        if s.attached || size != 0 || flags != 0 { return EOPNOTSUPP; }
        if knix_darwin_rt::sys_mprotect(s.base,align_up(s.size,PAGE_SIZE),
            knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE) != 0 { return EACCES; }
        s.attached = true;
        return s.base as! i64;
    }
    return EINVAL;
}

// Linux standard signals use their guest numbers as indices. Slot zero
// records membership, and the mailbox is shared only by this fork family.
let SIGNAL_SLOTS: i64 = 32;
let PID_LIMIT: i64 = 100000;

struct TerminalMember {
    pid: i32 = 0,
    group: i32 = 0,
}

root struct GuestState {
    mappings: knix_execution::ImageMappings = knix_execution::ImageMappings {},
    peer_table: u64 = 0,
    family: u64 = 0,
    inbox: u64 = 0,
    alarm: Alarm = Alarm {},
    death_parent: i32 = 0,
    death_signal: i32 = 0,
    child_pid: i32 = 0,
    terminal_members: TerminalMember[64] = [TerminalMember {};64],
    child_status: i32 = 0,
    child_pending: bool = false,
    last_segment: i64 = 0,
    sysv_segments: Segment[32] = [Segment {};32],
    creds: knix_policy::Credentials = knix_policy::Credentials {},
    grants: knix_policy::GrantSet = knix_policy::GrantSet {},
    deadline_ms: i64 = 0,
    brk_base: u64 = 0,
    brk_cur: u64 = 0,
    brk_limit: u64 = 0,
    stub_va: u64 = 0,
    exited: bool = false,
    exit_code: i64 = 0,
    text_start: u64 = 0,
    text_end: u64 = 0,
    actions: knix_execution::SignalActions = knix_execution::SignalActions {},
    pids: knix_pid_ns::Scope = knix_pid_ns::Scope {},
    mapped_user: knix_policy::Identity = knix_policy::Identity {},
    filters: knix_filter::Store = knix_filter::Store {},
    shared: knix_execution::SharedViews = knix_execution::SharedViews {},
    share_fs: bool = false,
    vfork_notify: i32 = -1,
    threads: knix_darwin_threads::State = knix_darwin_threads::State {},
    segments: knix_darwin_text::Segments = knix_darwin_text::Segments {},
    anonymous: knix_anon::Regions = knix_anon::Regions {},
}

// Called only after all allocations for the new image have succeeded.
// Host signal stacks, the peer table and loader helper pages have separate lifetimes.
fn replace_image(st: GuestState&, program: const LoadedImage&, loader: const LoadedImage&,
                 stack: u64, heap: u64, capacity: u64) {
    for r in st.mappings.ranges {
        let _ = knix_darwin_rt::sys_munmap(r.start,r.limit-r.start);
    }
    st.mappings.ranges.clear();
    st.anonymous.spans.clear();
    st.shared.entries.clear();
    knix_execution::own_mapping(st.mappings,program.reserve_base,program.reserve_base+program.reserve_len);
    knix_execution::own_mapping(st.mappings,loader.reserve_base,loader.reserve_base+loader.reserve_len);
    knix_execution::own_mapping(st.mappings,stack,stack+GUEST_STACK_SIZE);
    knix_execution::own_mapping(st.mappings,heap,heap+capacity);
    st.brk_base = heap;
    st.brk_cur = heap;
    st.brk_limit = heap+capacity;
    st.stub_va = if loader.reserve_len != 0 { loader.stub_va } else { program.stub_va };
}

fn resolve_at_base(fs: const knix_darwin_fs::DarwinFs&, dirfd: i64, base_out: u8[>..]&) -> bool {
    base_out.clear();
    if dirfd == -100 { // Linux AT_FDCWD
        base_out.append(knix_darwin_fs::fstr_view(fs.cwd));
        return true;
    }
    if dirfd < 0 || dirfd >= knix_darwin_fs::MAX_FDS { return false; }
    let e: const knix_darwin_fs::FdEntry& = fs.fds[dirfd];
    if e.kind == .Free || e.guest_path.len == 0 { return false; }
    base_out.append(knix_darwin_fs::fstr_view(e.guest_path));
    return true;
}

fn guest_pid(st: const GuestState&) -> i32 {
    return knix_pid_ns::visible(st.pids,knix_darwin_rt::sys_getpid());
}

fn enter_user_scope(st: GuestState&, fs: knix_darwin_fs::DarwinFs&) {
    st.threads.slots[st.threads.current].rights = knix_user_ns::Rights {knix_user_ns::MAPPING_RIGHTS,knix_user_ns::MAPPING_RIGHTS};
    if fs.scope.depth == 0 { st.mapped_user = knix_policy::Identity {st.creds.user.real,st.creds.group.real}; }
    fs.scope = knix_user_ns::Scope {knix_darwin_rt::sys_getpid(),fs.scope.depth+1,st.creds.user.effective,st.creds.group.effective};
    st.creds = knix_user_ns::visible(fs.scope);
}

fn refresh_scope_file(scope: const knix_user_ns::Scope&, e: knix_darwin_fs::FdEntry&) {
    let kind = knix_user_ns::file(knix_darwin_fs::fstr_view(e.guest_path));
    if kind == .SetGroups {
        knix_darwin_fs::fstr_set(e.vtext,if scope.deny_groups { "deny\n" } else { "allow\n" });
        return;
    }
    let inner = if kind == .UserMap { scope.uid } else { scope.gid };
    let outer = if kind == .UserMap { scope.outer_uid } else { scope.outer_gid };
    if inner == knix_policy::UNCHANGED_ID { e.vtext.len = 0; return; }
    knix_darwin_fs::fstr_set(e.vtext,str(inner," ",outer," 1\n"));
}

// Private datagram pairs preserve record boundaries, including across fork
// and SCM_RIGHTS. Prefix every record so enabling PASSCRED never depends on
// the sender's copy of the receiver's socket options.
let PACKET_HEADER: i64 = 20;
fn packet_prefix(e: const knix_darwin_fs::FdEntry&) -> i64 {
    return if e.local_pair && (e.sock_type == 2 || e.sock_type == 5) { PACKET_HEADER } else { 0 };
}

fn stamp_packet(st: const GuestState&, fs: const knix_darwin_fs::DarwinFs&, data: u8[:]) {
    let ids = if fs.scope.depth == 0 { knix_policy::Identity {st.creds.user.real,st.creds.group.real} } else { st.mapped_user };
    knix_darwin_fs::put_le32(data,0,knix_darwin_rt::sys_getpid() as u64);
    knix_darwin_fs::put_le32(data,4,ids.uid);
    knix_darwin_fs::put_le32(data,8,ids.gid);
    knix_darwin_fs::put_le32(data,12,st.pids.init as u64);
    knix_darwin_fs::put_le32(data,16,st.pids.outer_init as u64);
}

// Fork descendants share a sparse table for private XDG stream sockets.
// Match the entire Darwin audit token (including PID generation), never
// infer a guest identity from a numeric PID or a pathname alone. Only use
// this for unprivileged launches whose outer UID/GID cannot change.
let PEER_TABLE_BYTES: u64 = 131072*64;
fn publish_peer(st: const GuestState&, fs: const knix_darwin_fs::DarwinFs&) {
    if st.peer_table == 0 { return; }
    var entry: u8[52] = [0;52];
    var count: u32 = 8;
    if knix_darwin_rt::task_audit(entry[0],count) != 0 || count != 8 { return; }
    let pid = read_le32(entry[..],20) as u64;
    if pid == 0 || pid*64 >= PEER_TABLE_BYTES { return; }
    stamp_packet(st,fs,entry[32..]);
    let _ = knix_darwin_rt::knix_darwin_write_mem(st.peer_table+pid*64,entry[0],52);
}

fn identify_peer(st: const GuestState&, e: knix_darwin_fs::FdEntry&) {
    if st.peer_table == 0 || e.sock_domain != 1 || e.sock_type != 1 { return; }
    var token: u8[32] = [0;32];
    var size: u32 = 32;
    // SOL_LOCAL, LOCAL_PEERTOKEN
    if knix_darwin_rt::sys_getsockopt(e.host_fd,0,6,token[0],size) != 0 || size != 32 { return; }
    let pid = read_le32(token[..],20) as u64;
    if pid == 0 || pid*64 >= PEER_TABLE_BYTES { return; }
    var entry: u8[52] = [0;52];
    let _ = knix_darwin_rt::knix_darwin_read_mem(entry[0],st.peer_table+pid*64,52);
    if entry[..32] != token[..] || read_le32(entry[..],32) != pid { return; }
    for i in e.peer.len { e.peer[i] = entry[32+i]; }
    e.local_pair = true;
}

fn do_write_bytes(st: GuestState&, fs: knix_darwin_fs::DarwinFs&, fd: i64, data: const u8[:]) -> i64 {
    if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
    let e: knix_darwin_fs::FdEntry& = fs.fds[fd];
    if e.kind == .Free { return EBADF; }
    if e.sock_domain == knix_netlink::FAMILY { return knix_netlink::request(fs,fd,guest_pid(st) as u32,data); }
    if e.kind == .VirtualText && e.namespace_owner != 0 {
        if (e.flags&3) == 0 { return EBADF; }
        if e.offset != 0 || e.namespace_depth != fs.scope.depth || e.namespace_owner != fs.scope.owner { return EPERM; }
        let kind = knix_user_ns::file(knix_darwin_fs::fstr_view(e.guest_path));
        let result = knix_user_ns::write(fs.scope,knix_darwin_rt::sys_getpid(),st.threads.slots[st.threads.current].rights,kind,data);
        if result >= 0 {
            st.creds = knix_user_ns::visible(fs.scope);
            e.offset = result as u64;
        }
        return result;
    }
    if e.kind == .StdOut || e.kind == .StdErr {
        let permitted = if e.kind == .StdOut { st.grants.stdout } else { st.grants.stderr };
        if !permitted { return EPERM; }
        if data.len == 0 { return 0; }
        let room = if fs.output_limit > fs.output_used { fs.output_limit - fs.output_used } else { 0 };
        if room == 0 { return EFBIG; }
        let want = min(data.len as u64, room);
        let n = knix_darwin_rt::sys_write(e.host_fd, data[0], want);
        if n < 0 { return knix_darwin_rt::last_linux_errno(); }
        fs.output_used += n as u64;
        return n;
    }
    if e.kind == .Counter {
        if data.len != 8 { return EINVAL; }
        let value = read_le64(data,0);
        if value == knix_event_counters::INVALID_VALUE { return EINVAL; }
        return if knix_event_counters::try_add(fs.fds[e.event_root].counter,value) { 8 } else { -11 };
    }
    if e.kind == .DevNull { return data.len; }
    if e.kind == .DevFull { return ENOSPC; }
    if e.kind == .HostFile || e.kind == .Pipe || e.kind == .Socket {
        if e.read_only { return EBADF; }
        if packet_prefix(e) != 0 {
            var record: u8[>..] = [];
            record.resize(PACKET_HEADER,0);
            stamp_packet(st,fs,record[..]);
            record.append(data);
            let sent = knix_darwin_rt::sys_write(e.host_fd,record[0],record.len as u64);
            return if sent < 0 { knix_darwin_rt::last_linux_errno() } else { sent-PACKET_HEADER };
        }
        if data.len == 0 { return 0; }
        let n = knix_darwin_rt::sys_write(e.host_fd, data[0], data.len as u64);
        if n > 0 { knix_notify::activity(fs,fd,2); }
        return if n < 0 { knix_darwin_rt::last_linux_errno() } else { n };
    }
    if e.kind == .Memfd {
        let mid = e.memfd_id;
        if mid < 0 || (mid as i64) >= knix_darwin_fs::MAX_MEMFDS || !fs.memfd_slots[mid].active { return EBADF; }
        if data.len == 0 { return 0; }
        if e.offset > (knix_darwin_fs::MAX_MEMFD_BYTES as u64) ||
           (data.len as u64) > (knix_darwin_fs::MAX_MEMFD_BYTES as u64) - e.offset {
            return ENOMEM;
        }
        let previous = fs.memfd_slots[mid].len;
        let end = (e.offset as i64) + data.len;
        if end > fs.memfd_slots[mid].len && !knix_darwin_fs::memfd_resize(fs, mid, end) { return ENOMEM; }
        let base = fs.memfd_slots[mid].off + (e.offset as i64);
        if e.host_fd >= 0 {
            let wrote = knix_darwin_rt::sys_pwrite(e.host_fd,data[0],data.len as u64,e.offset as i64);
            fs.memfd_slots[mid].len = if wrote > 0 { max(previous,(e.offset as i64)+wrote) } else { previous };
            if wrote < 0 { return knix_darwin_rt::last_linux_errno(); }
            e.offset += wrote as u64;
            return wrote;
        }
        for i in data.len { fs.memfd_pool[base + i] = data[i]; }
        e.offset = end as u64;
        return data.len;
    }
    if e.kind == .SshAgentProxy {
        if e.ssh_broken { return EPIPE; }
        if data.len > 0 {
            fs.ssh_tx.append(data);
            knix_darwin_fs::ssh_agent_process_tx(fs, fd);
        }
        return data.len;
    }
    return EBADF;
}

fn do_read_bytes(fs: knix_darwin_fs::DarwinFs&, files: const knix_resources::VirtualFiles&, fd: i64, out: u8[:]) -> i64 {
    if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
    let e: knix_darwin_fs::FdEntry& = fs.fds[fd];
    if e.kind == .Free { return EBADF; }
    if e.kind == .Counter {
        if out.len < 8 { return EINVAL; }
        let value = knix_event_counters::take(fs.fds[e.event_root].counter);
        if value == 0 { return -11; }
        knix_darwin_fs::put_le64(out,0,value);
        return 8;
    }
    if e.kind == .Notify { return knix_notify::read(fs,fd,out); }
    if out.len == 0 { return 0; }
    if e.kind == .StdInSnapshot {
        let total = fs.stdin_bytes.len as u64;
        if e.offset >= total { return 0; }
        let n = min(out.len as u64, total - e.offset) as i64;
        for i in n { out[i] = fs.stdin_bytes[(e.offset as i64) + i]; }
        e.offset += n as u64;
        return n;
    }
    if e.kind == .StdInHost || e.kind == .HostFile || e.kind == .Pipe || e.kind == .Socket {
        if packet_prefix(e) != 0 {
            var record: u8[>..] = [];
            record.resize(PACKET_HEADER+out.len,0);
            let got = knix_darwin_rt::sys_read(e.host_fd,record[0],record.len as u64);
            if got < 0 { return knix_darwin_rt::last_linux_errno(); }
            if got < PACKET_HEADER { return EIO; }
            for i in got-PACKET_HEADER { out[i] = record[i+PACKET_HEADER]; }
            return got-PACKET_HEADER;
        }
        let n = knix_darwin_rt::sys_read(e.host_fd, out[0], out.len as u64);
        if n > 0 { knix_notify::activity(fs,fd,1); }
        return if n < 0 { knix_darwin_rt::last_linux_errno() } else { n };
    }
    if e.kind == .SnapshotFile {
        let snap = knix_resources::file_bytes(files, knix_resources::FileId { e.snap_id }, e.offset, out.len);
        for i in snap.len { out[i] = snap[i]; }
        e.offset += snap.len as u64;
        return snap.len;
    }
    if e.kind == .VirtualText {
        if e.namespace_owner != 0 {
            if (e.flags&3) == 1 { return EBADF; }
            if e.namespace_depth == fs.scope.depth { refresh_scope_file(fs.scope,e); }
        }
        // Large machines can have more CPU records than a FixedStr holds.
        var records: u8[>..] = [];
        if knix_darwin_fs::fstr_view(e.guest_path) == "/proc/cpuinfo" { cpu_info(knix_darwin_rt::online_cpus(),records); }
        let vt: const u8[:] = if knix_darwin_fs::fstr_view(e.guest_path) == "/etc/hosts" {
            fs.net.domains.hosts[..fs.net.domains.len]
        } else if records.len > 0 { records[..] } else { knix_darwin_fs::fstr_view(e.vtext) };
        let total = vt.len as u64;
        if e.offset >= total { return 0; }
        let n = min(out.len as u64, total - e.offset) as i64;
        for i in n { out[i] = vt[(e.offset as i64) + i]; }
        e.offset += n as u64;
        return n;
    }
    if e.kind == .Memfd {
        let mid = e.memfd_id;
        if mid < 0 || (mid as i64) >= knix_darwin_fs::MAX_MEMFDS || !fs.memfd_slots[mid].active { return EBADF; }
        let total = fs.memfd_slots[mid].len as u64;
        if e.offset >= total { return 0; }
        let n = min(out.len as u64, total - e.offset) as i64;
        let base = fs.memfd_slots[mid].off + (e.offset as i64);
        if e.host_fd >= 0 && n > 0 {
            let got = knix_darwin_rt::sys_pread(e.host_fd,out[0],n as u64,e.offset as i64);
            if got < 0 { return knix_darwin_rt::last_linux_errno(); }
            e.offset += got as u64;
            return got;
        }
        for i in n { out[i] = fs.memfd_pool[base + i]; }
        e.offset += n as u64;
        return n;
    }
    if e.kind == .DevNull { return 0; }
    if e.kind == .DevZero {
        for i in out.len { out[i] = 0; }
        return out.len;
    }
    if e.kind == .DevRandom {
        var off: i64 = 0;
        while off < out.len {
            let chunk = min(256, out.len - off) as u64;
            if knix_darwin_rt::sys_getentropy(out[off], chunk) != 0 { return EIO; }
            off += chunk as i64;
        }
        return out.len;
    }
    if e.kind == .SshAgentProxy {
        let avail = fs.ssh_rx.len - fs.ssh_rx_pos;
        if avail <= 0 { return if e.ssh_broken { 0 } else { EAGAIN }; }
        let n = min(out.len, avail);
        for i in n { out[i] = fs.ssh_rx[fs.ssh_rx_pos + i]; }
        fs.ssh_rx_pos += n;
        if fs.ssh_rx_pos == fs.ssh_rx.len { fs.ssh_rx.clear(); fs.ssh_rx_pos = 0; }
        return n;
    }
    return EBADF;
}

fn seal_root(fs: knix_darwin_fs::DarwinFs&) {
    fs.empty_root = true;
    knix_darwin_fs::fstr_set(fs.cwd,"/");
}

// An inherited proc directory permits relative inspection of this task.
// Absolute paths and mount traversal stay closed after the root transition.
fn proc_task_id(st: const GuestState&, path: const u8[:]) -> u64 {
    let prefix = "/proc/self/task/";
    if path.len <= prefix.len || path[..prefix.len] != prefix || path[prefix.len] == 48 { return 0; }
    var id: u64 = 0;
    for ch in path[prefix.len..] {
        if ch < 48 || ch > 57 { return 0; }
        id = id*10 + ch - 48;
        if id > 0x7fffffff { return 0; }
    }
    return if knix_execution::thread_slot(st.threads.group,id) >= 0 { id } else { 0 };
}

fn proc_relative(base: const u8[:], raw: const u8[:], path: const u8[:], task: u64) -> bool {
    return raw.len > 0 && raw[0] != 47 && proc_dir(base) && (proc_dir(path) || task != 0);
}

fn proc_dir(path: const u8[:]) -> bool {
    return path == "/proc" || path == "/proc/self/ns" || path == "/proc/self" || path == "/proc/self/fd" || path == "/proc/self/task";
}

// All Darwin worker processes draw from the host's online CPU set. Guest
// thread switching within one process still occurs at the signal gate.
fn cpu_info(count: i64, text: u8[>..]&) {
    for i in count { text.append(str("processor\t: ",i,"\nCPU architecture: 8\n\n")); }
}

fn resource_text(st: const GuestState&, path: const u8[:], text: u8[>..]&) {
    if path.len >= 12 && path[..6] == "/proc/" && path[path.len-5..] == "/stat" {
        let pid = guest_pid(st);
        if path != "/proc/self/stat" && path != str("/proc/",pid,"/stat") { return; }
        // Linux proc_pid_stat has 52 fields. Use the group's live thread
        // count (field 20), never the native worker's host thread count.
        let name = st.threads.slots[0].name;
        var n: i64 = 0;
        while n < 15 && name[n] != 0 { n += 1; }
        let comm: const u8[:] = if n > 0 { name[..n] } else { "guest" };
        text.append(str(pid," (",comm,") R ",st.pids.parent));
        for field in 48 {
            let index = field+5;
            if index == 20 { text.append(str(" ",st.threads.group.active)); }
            else if index == 18 { text.append(" 20"); }
            else { text.append(" 0"); }
        }
        text.push(10);
        return;
    }
    if path == "/proc/meminfo" {
        let total = knix_darwin_rt::host_counter("hw.memsize") / 1024;
        let free = min(total,knix_darwin_rt::host_counter("vm.page_free_count") * (PAGE_SIZE / 1024));
        let cache = knix_darwin_rt::host_counter("vm.page_pageable_external_count") * (PAGE_SIZE / 1024);
        text.append(str("MemTotal: ",total," kB\nMemFree: ",free," kB\nMemAvailable: ",min(total,free+cache)," kB\nCached: ",cache," kB\n"));
        return;
    }
    let prefix = "/sys/devices/system/cpu/";
    if path != "/proc/cpuinfo" && (path.len <= prefix.len || path[..prefix.len] != prefix) { return; }
    let count = knix_darwin_rt::online_cpus();
    if path == "/proc/cpuinfo" {
        cpu_info(count,text);
        return;
    }
    let leaf = path[prefix.len..];
    if leaf == "possible" || leaf == "present" || leaf == "online" {
        if count == 1 { text.append("0\n"); } else { text.append(str("0-",count-1,"\n")); }
        return;
    }
    if leaf == "kernel_max" { text.append(str(count-1,"\n")); return; }
    if leaf.len < 5 || leaf[..3] != "cpu" { return; }
    var id: i64 = 0;
    var pos: i64 = 3;
    while pos < leaf.len && leaf[pos] >= 48 && leaf[pos] <= 57 {
        id = id*10 + leaf[pos] - 48;
        if id >= count { return; }
        pos += 1;
    }
    if pos == 3 || (pos > 4 && leaf[3] == 48) { return; }
    let key = leaf[pos..];
    if key == "/topology/core_id" || key == "/topology/thread_siblings_list" { text.append(str(id,"\n")); }
    if key == "/topology/physical_package_id" { text.append("0\n"); }
    if key == "/topology/core_siblings_list" {
        if count == 1 { text.append("0\n"); } else { text.append(str("0-",count-1,"\n")); }
    }
}

fn do_openat(st: const GuestState&, fs: knix_darwin_fs::DarwinFs&, files: const knix_resources::VirtualFiles&, dirfd: i64, path_addr: u64, lflags: u64, mode: u64) -> i64 {
    var raw: u8[>..] = [];
    if !knix_darwin_fs::read_guest_cstr(path_addr, raw) { return EFAULT; }
    var base: u8[>..] = [];
    if !resolve_at_base(fs, dirfd, base) { return EBADF; }
    var norm: u8[>..] = [];
    if !knix_darwin_fs::normalize_guest_path(base[..], raw[..], norm) { return ENOENT; }
    let p = norm[..];
    let task = proc_task_id(st,p);
    if fs.empty_root && !proc_relative(base[..],raw[..],p,task) { return ENOENT; }
    let slot = knix_darwin_fs::alloc_fd(fs);
    if slot < 0 { return EMFILE; }
    let cloexec = (lflags & 0x80000) != 0;

    if p == "/dev/video0" && knix_video::enabled(fs) {
        if (lflags&0x10240)!=0 { return EINVAL; }
        fs.fds[slot] = knix_darwin_fs::FdEntry {kind:.Video,flags:lflags,cloexec:cloexec};
        knix_darwin_fs::fstr_set(fs.fds[slot].guest_path,p);
        return slot;
    }
    if p == "/dev/null" || p == "/dev/log/main" || p == "/dev/log/events" || p == "/dev/log/system" || p == "/dev/log/radio" {
        fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .DevNull, cloexec: cloexec };
        return slot;
    }
    if p == "/dev/__properties__" {
        if (lflags & 3) != 0 { return EACCES; }
        fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .VirtualText, cloexec: cloexec, read_only: true };
        knix_darwin_fs::fstr_set(fs.fds[slot].guest_path, p);
        return slot;
    }
    if p == "/dev/zero" { fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .DevZero, cloexec: cloexec }; return slot; }
    if p == "/dev/full" { fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .DevFull, cloexec: cloexec }; return slot; }
    if p == "/dev/urandom" || p == "/dev/random" {
        fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .DevRandom, cloexec: cloexec };
        return slot;
    }
    if p == "/etc/hosts" && fs.net.domains.count > 0 {
        if (lflags&3) != 0 { return EPERM; }
        fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .VirtualText, cloexec: cloexec, read_only: true };
        // Read the execution snapshot directly. FixedStr only holds 512 bytes.
        knix_darwin_fs::fstr_set(fs.fds[slot].guest_path, p);
        return slot;
    }
    if p == "/etc/resolv.conf" && fs.net.mode == .Online && fs.net.domains.count == 0 {
        fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .VirtualText, cloexec: cloexec, read_only: true };
        knix_darwin_fs::fstr_set(fs.fds[slot].vtext, "nameserver 1.1.1.1\nnameserver 8.8.8.8\n");
        knix_darwin_fs::fstr_set(fs.fds[slot].guest_path, p);
        return slot;
    }
    if knix_user_ns::file(p) != .None {
        if fs.scope.owner == 0 && (lflags&3) != 0 { return EPERM; }
        if (lflags&3) == 3 { return EINVAL; }
        fs.fds[slot] = knix_darwin_fs::FdEntry {kind:.VirtualText,flags:lflags,cloexec:cloexec,namespace_owner:fs.scope.owner,namespace_depth:fs.scope.depth};
        knix_darwin_fs::fstr_set(fs.fds[slot].guest_path,p);
        if fs.scope.owner == 0 && knix_user_ns::file(p) != .SetGroups {
            knix_darwin_fs::fstr_set(fs.fds[slot].vtext,"0 0 4294967295\n");
        } else { refresh_scope_file(fs.scope,fs.fds[slot]); }
        return slot;
    }
    var cpu: u8[>..] = [];
    resource_text(st,p,cpu);
    if cpu.len>0 || p == "/proc/sys/fs/inotify/max_user_watches" {
        if (lflags & 0x243) != 0 { return EROFS; }
        fs.fds[slot] = knix_darwin_fs::FdEntry {kind:.VirtualText,cloexec:cloexec,read_only:true};
        if cpu.len>0 { knix_darwin_fs::fstr_set(fs.fds[slot].vtext,cpu[..]); }
        else { knix_darwin_fs::fstr_set(fs.fds[slot].vtext,str(knix_darwin_fs::WATCHES,"\n")); }
        knix_darwin_fs::fstr_set(fs.fds[slot].guest_path,p);
        return slot;
    }
    if p == "/proc/self/mountinfo" {
        fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .VirtualText, cloexec: cloexec, read_only: true };
        knix_darwin_fs::fstr_set(fs.fds[slot].vtext, "1 1 0:1 / / ro - knix knix ro\n");
        knix_darwin_fs::fstr_set(fs.fds[slot].guest_path, p);
        return slot;
    }

    let ventry, vstat = knix_resources::resolve_path(files, knix_resources::DirectoryId {}, p);
    if vstat == .Found && ventry.kind == .File {
        if (lflags & 3) != 0 || (lflags & 0x200) != 0 { return EROFS; }
        fs.fds[slot] = knix_darwin_fs::FdEntry {
            kind: .SnapshotFile, snap_id: ventry.resource, offset: 0,
            flags: lflags, cloexec: cloexec, read_only: true,
        };
        knix_darwin_fs::fstr_set(fs.fds[slot].guest_path, p);
        return slot;
    }

    var rel: u8[>..] = [];
    let midx = knix_darwin_fs::resolve_mount(fs, p, rel);
    if midx < 0 && ((p=="/dev" && knix_video::enabled(fs)) || knix_darwin_fs::is_virtual_ancestor(fs,p) || proc_dir(p) || task != 0) {
        if (lflags & 0x243) != 0 { return EROFS; }
        fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .HostDir, flags: lflags, cloexec: cloexec, read_only: true };
        knix_darwin_fs::fstr_set(fs.fds[slot].guest_path, p);
        return slot;
    }
    if midx < 0 { return ENOENT; }
    let wants_write = (lflags & 3) != 0 || (lflags & (0x40 | 0x200)) != 0;
    if fs.mounts[midx].read_only && wants_write { return EROFS; }
    var rel_c: u8[>..] = [];
    knix_darwin_fs::cstr(rel[..], rel_c);
    let dflags = knix_darwin_fs::linux_to_darwin_oflags(lflags);
    let m = ((mode as u32) & ~fs.umask) & 0x1ff;
    var prior = knix_darwin_rt::DarwinStat {};
    let created = fs.watches.len > 0 && (lflags&0x40)!=0 &&
        knix_darwin_rt::sys_fstatat(fs.mounts[midx].root_fd,rel_c[0],prior,knix_darwin_rt::AT_SYMLINK_NOFOLLOW)!=0;
    let hfd = knix_darwin_rt::knix_darwin_openat(fs.mounts[midx].root_fd, rel_c[0], dflags, m);
    if hfd < 0 { return knix_darwin_rt::last_linux_errno(); }
    var dst = knix_darwin_rt::DarwinStat {};
    let is_dir = knix_darwin_rt::sys_fstat(hfd, dst) == 0 && (dst.mode & 0xf000) == 0x4000;
    fs.fds[slot] = knix_darwin_fs::FdEntry {
        kind: if is_dir { knix_darwin_fs::FdKind.HostDir } else { knix_darwin_fs::FdKind.HostFile },
        host_fd: hfd,
        flags: lflags,
        cloexec: cloexec,
        read_only: fs.mounts[midx].read_only,
    };
    knix_darwin_fs::fstr_set(fs.fds[slot].guest_path, p);
    if created { knix_notify::change(fs,p,0x100,is_dir); }
    knix_notify::change(fs,p,0x20,is_dir);
    return slot;
}

// Linux and Darwin use different O_NONBLOCK bits. The host open file
// description is shared by dup, so read the current flags on each call.
fn pipe_status(hfd:i32, update:bool, flags:u64) -> i64 {
    let current=knix_darwin_rt::knix_darwin_fcntl_arg(hfd,knix_darwin_rt::D_F_GETFL,0);
    if current<0 {return knix_darwin_rt::last_linux_errno();}
    let bit=knix_darwin_rt::D_O_NONBLOCK;
    if !update {return (current & 3) as i64 | (if (current & bit)!=0 {0x800} else {0});}
    let next=if (flags & 0x800)!=0 {current | bit} else {current & ~bit};
    if knix_darwin_rt::knix_darwin_fcntl_arg(hfd,knix_darwin_rt::D_F_SETFL,next)<0 {
        return knix_darwin_rt::last_linux_errno();
    }
    return 0;
}

fn duplicate_fd(fs: knix_darwin_fs::DarwinFs&, src: i64, dst: i64, cloexec: bool) -> i64 {
    if fs.fds[src].kind == .Video { return EOPNOTSUPP; }
    if fs.fds[src].event_root < 0 && (fs.fds[src].kind == .Pipe || fs.fds[src].kind == .Socket) {
        fs.fds[src].event_root = src;
    }
    var copy = fs.fds[src];
    copy.cloexec = cloexec;
    if copy.host_fd >= 0 && copy.kind != .StdOut && copy.kind != .StdErr && copy.kind != .StdInHost {
        copy.host_fd = knix_darwin_rt::sys_dup(copy.host_fd);
        if copy.host_fd < 0 { return knix_darwin_rt::last_linux_errno(); }
    }
    if copy.socket_aux >= 0 {
        copy.socket_aux = knix_darwin_rt::sys_dup(copy.socket_aux);
        if copy.socket_aux < 0 {
            let err = knix_darwin_rt::last_linux_errno();
            let _ = knix_darwin_rt::sys_close(copy.host_fd);
            return err;
        }
    }
    copy.dir_ptr = 0;
    copy.pending_dirent = 0;
    if copy.kind == .Memfd { knix_darwin_fs::memfd_retain(fs, copy.memfd_id); }
    fs.fds[dst] = copy;
    return dst;
}

fn do_close(fs: knix_darwin_fs::DarwinFs&, fd: i64) -> i64 {
    if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
    let e: knix_darwin_fs::FdEntry& = fs.fds[fd];
    if e.kind == .Free { return EBADF; }
    if e.kind == .Notify { knix_notify::close(fs,fd); }
    if fs.watches.len != 0 && (e.kind == .HostFile || e.kind == .HostDir) {
        let path = e.guest_path;
        knix_notify::change(fs,knix_darwin_fs::fstr_view(path),if (e.flags&3)!=0 { 8 } else { 16 },e.kind == .HostDir);
    }
    knix_darwin_events::forget(fs,fd);
    if e.kind == .HostDir && e.dir_ptr != 0 {
        let _ = knix_darwin_rt::sys_closedir(e.dir_ptr);
    }
    if e.host_fd >= 0 && e.kind != .StdOut && e.kind != .StdErr && e.kind != .StdInHost {
        let _ = knix_darwin_rt::sys_close(e.host_fd);
    }
    if e.socket_aux >= 0 { let _ = knix_darwin_rt::sys_close(e.socket_aux); }
    if e.kind == .SshAgentProxy && fs.ssh_active_conns > 0 {
        fs.ssh_active_conns -= 1;
    }
    if e.kind == .Memfd { knix_darwin_fs::memfd_release(fs, e.memfd_id); }
    fs.fds[fd] = knix_darwin_fs::FdEntry {};
    return 0;
}

fn descriptor_stat(st: const GuestState&, fs: const knix_darwin_fs::DarwinFs&, files: const knix_resources::VirtualFiles&,
                   dirfd: i64, dst_addr: u64, is_statx: bool) -> i64 {
    if dirfd < 0 || dirfd >= knix_darwin_fs::MAX_FDS { return EBADF; }
    let e: const knix_darwin_fs::FdEntry& = fs.fds[dirfd];
    if e.kind == .Free { return EBADF; }
    var dst = knix_darwin_rt::DarwinStat {};
    if e.kind == .HostDir && e.host_fd < 0 {
        let tid = proc_task_id(st,knix_darwin_fs::fstr_view(e.guest_path));
        dst = knix_darwin_fs::synthetic_stat(0x416d, 0, if tid == 0 { 2000 } else { 5000+tid });
        if knix_darwin_fs::fstr_view(e.guest_path) == "/proc/self/task" { dst.nlink = (2+st.threads.group.active) as u16; }
    } else if e.kind == .HostFile || e.kind == .HostDir || e.kind == .Pipe || e.kind == .Socket ||
       e.kind == .StdOut || e.kind == .StdErr || e.kind == .StdInHost {
        if knix_darwin_rt::sys_fstat(e.host_fd, dst) != 0 { return knix_darwin_rt::last_linux_errno(); }
    } else if e.kind == .SnapshotFile {
        let sz = knix_resources::file_size(files, knix_resources::FileId { e.snap_id });
        dst = knix_darwin_fs::synthetic_stat(0x8124, sz, (1000 + e.snap_id) as u64);
    } else if e.kind == .VirtualText {
        var records: u8[>..] = [];
        if knix_darwin_fs::fstr_view(e.guest_path) == "/proc/cpuinfo" { cpu_info(knix_darwin_rt::online_cpus(),records); }
        if knix_darwin_fs::fstr_view(e.guest_path) == "/etc/hosts" {
            dst = knix_darwin_fs::synthetic_stat(0x8124,fs.net.domains.len,902);
        } else {
            dst = knix_darwin_fs::synthetic_stat(0x8124, max(e.vtext.len,records.len), 900);
        }
    } else if e.kind == .Memfd {
        let msz: i64 = if e.memfd_id >= 0 && (e.memfd_id as i64) < knix_darwin_fs::MAX_MEMFDS && fs.memfd_slots[e.memfd_id].active {
            fs.memfd_slots[e.memfd_id].len
        } else { 0 };
        dst = knix_darwin_fs::synthetic_stat(0x8180, msz, (950 + max(0, e.memfd_id as i64)) as u64);
    } else {
        dst = knix_darwin_fs::synthetic_stat(0x21b6, 0, 500);
    }
    return if is_statx {
        knix_darwin_fs::write_linux_statx(dst_addr, dst, st.creds.user.effective, st.creds.group.effective)
    } else {
        knix_darwin_fs::write_linux_stat(dst_addr, dst, st.creds.user.effective, st.creds.group.effective)
    };
}

fn proc_descriptor(fs: const knix_darwin_fs::DarwinFs&, base: const u8[:], raw: const u8[:], digits: const u8[:]) -> i64 {
    if digits.len == 0 || (fs.empty_root && (raw.len == 0 || raw[0] == 47 || !proc_dir(base))) { return -1; }
    var fd: i64 = 0;
    for ch in digits {
        if ch < 48 || ch > 57 { return -1; }
        fd = fd*10+(ch-48);
        if fd >= knix_darwin_fs::MAX_FDS { return -1; }
    }
    return if fs.fds[fd].kind == .Free { -1 } else { fd };
}

fn do_stat_common(st: const GuestState&, fs: const knix_darwin_fs::DarwinFs&, files: const knix_resources::VirtualFiles&,
                  dirfd: i64, path_addr: u64, dst_addr: u64, flags: u64, is_statx: bool) -> i64 {
    if dst_addr == 0 { return EFAULT; }
    if path_addr == 0 && (flags&0x1000) != 0 { return descriptor_stat(st,fs,files,dirfd,dst_addr,is_statx); }
    var raw: u8[>..] = [];
    if !knix_darwin_fs::read_guest_cstr(path_addr, raw) { return EFAULT; }
    if raw.len == 0 && (flags&0x1000) != 0 { return descriptor_stat(st,fs,files,dirfd,dst_addr,is_statx); }
    var base: u8[>..] = [];
    if !resolve_at_base(fs, dirfd, base) { return EBADF; }
    var norm: u8[>..] = [];
    if !knix_darwin_fs::normalize_guest_path(base[..], raw[..], norm) { return ENOENT; }
    let p = norm[..];
    if p.len > 14 && p[..14] == "/proc/self/fd/" && (flags&0x100)==0 {
        let fd = proc_descriptor(fs,base[..],raw[..],p[14..]);
        if fd < 0 { return ENOENT; }
        return descriptor_stat(st,fs,files,fd,dst_addr,is_statx);
    }
    let task = proc_task_id(st,p);
    if fs.empty_root && !proc_relative(base[..],raw[..],p,task) { return ENOENT; }

    var dst = knix_darwin_rt::DarwinStat {};
    var info: u8[>..] = [];
    resource_text(st,p,info);
    if p == "/run/krun-agent/ssh-agent.sock" && fs.net.ssh_agent_enabled && fs.net.mode == .Online {
        dst = knix_darwin_fs::synthetic_stat(0xc180, 0, 4058);
    } else if p == "/dev" && knix_video::enabled(fs) {
        dst = knix_darwin_fs::synthetic_stat(0x416d,0,506);
    } else if p == "/dev/video0" && knix_video::enabled(fs) {
        dst = knix_darwin_fs::synthetic_stat(0x2180,0,507);
    } else if p == "/dev/null" || p == "/dev/zero" || p == "/dev/full" || p == "/dev/urandom" || p == "/dev/random" {
        dst = knix_darwin_fs::synthetic_stat(0x21b6, 0, 500);
    } else if info.len>0 {
        dst = knix_darwin_fs::synthetic_stat(0x8124,info.len,900);
    } else if p == "/proc/sys/fs/inotify/max_user_watches" {
        dst = knix_darwin_fs::synthetic_stat(0x8124,str(knix_darwin_fs::WATCHES,"\n").len,900);
    } else if p == "/proc/self/ns/pid" {
        dst = knix_darwin_fs::synthetic_stat(if (flags&0x100)!=0 { 0xa1ff } else { 0x8124 },0,knix_pid_ns::inode(st.pids));
    } else if p == "/proc/self/ns/user" {
        dst = knix_darwin_fs::synthetic_stat(if (flags&0x100)!=0 { 0xa1ff } else { 0x8124 },0,knix_user_ns::inode(fs.scope));
    } else if task != 0 {
        dst = knix_darwin_fs::synthetic_stat(0x416d,0,5000+task);
    } else if proc_dir(p) {
        dst = knix_darwin_fs::synthetic_stat(0x416d,0,2000);
        if p == "/proc/self/task" { dst.nlink = (2+st.threads.group.active) as u16; }
    } else if knix_user_ns::file(p) != .None {
        dst = knix_darwin_fs::synthetic_stat(0x81a4,0,905);
    } else if p == "/etc/hosts" && fs.net.domains.count > 0 {
        dst = knix_darwin_fs::synthetic_stat(0x8124,fs.net.domains.len,902);
    } else if p == "/etc/resolv.conf" && fs.net.mode == .Online && fs.net.domains.count == 0 {
        dst = knix_darwin_fs::synthetic_stat(0x8124, 38, 901);
    } else {
        let ventry, vstat = knix_resources::resolve_path(files, knix_resources::DirectoryId {}, p);
        if vstat == .Found {
            if ventry.kind == .File {
                let sz = knix_resources::file_size(files, knix_resources::FileId { ventry.resource });
                dst = knix_darwin_fs::synthetic_stat(0x816d, sz, (1000 + ventry.resource) as u64);
            } else {
                dst = knix_darwin_fs::synthetic_stat(0x416d, 0, (2000 + ventry.resource) as u64);
            }
        } else {
            var rel: u8[>..] = [];
            let midx = if (flags & 0x100) != 0 { knix_darwin_fs::resolve_mount(fs,p,rel) }
                       else { knix_darwin_fs::follow_mount(fs,p,rel) };
            if midx >= 0 {
                var rel_c: u8[>..] = [];
                knix_darwin_fs::cstr(rel[..], rel_c);
                let dflags = if (flags & 0x100) != 0 { knix_darwin_rt::AT_SYMLINK_NOFOLLOW } else { 0 };
                if knix_darwin_rt::sys_fstatat(fs.mounts[midx].root_fd, rel_c[0], dst, dflags) != 0 {
                    return knix_darwin_rt::last_linux_errno();
                }
            } else if knix_darwin_fs::is_virtual_ancestor(fs, p) {
                dst = knix_darwin_fs::synthetic_stat(0x416d, 0, 100);
            } else {
                return ENOENT;
            }
        }
    }
    return if is_statx {
        knix_darwin_fs::write_linux_statx(dst_addr, dst, st.creds.user.effective, st.creds.group.effective)
    } else {
        knix_darwin_fs::write_linux_stat(dst_addr, dst, st.creds.user.effective, st.creds.group.effective)
    };
}

fn emit_dirent(addr: u64, avail: u64, ino: u64, next: u64, dtype: u8, name: const u8[:]) -> u64 {
    let size = align_up(20 + (name.len as u64), 8);
    if size > avail || name.len > 255 { return 0; }
    var raw: u8[280] = [0; 280];
    knix_darwin_fs::put_le64(raw[..], 0, ino);
    knix_darwin_fs::put_le64(raw[..], 8, next);
    knix_darwin_fs::put_le16(raw[..], 16, size);
    raw[18] = dtype;
    for i in name.len { raw[19+i] = name[i]; }
    let _ = knix_darwin_rt::knix_darwin_write_mem(addr, raw[0], size);
    return size;
}

fn do_getdents64(st: const GuestState&, fs: knix_darwin_fs::DarwinFs&, files: const knix_resources::VirtualFiles&, fd: i64, buf_addr: u64, count: u64) -> i64 {
    if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
    let e: knix_darwin_fs::FdEntry& = fs.fds[fd];
    if e.kind != .HostDir { return ENOTDIR; }
    if count < 24 { return EINVAL; }
    var written: u64 = 0;
    let path = knix_darwin_fs::fstr_view(e.guest_path);
    if e.host_fd < 0 && path == "/dev" && knix_video::enabled(fs) {
        if e.offset > 0 { return 0; }
        let n = emit_dirent(buf_addr,count,507,1,2,"video0");
        if n == 0 { return EINVAL; }
        e.offset = 1;
        return n as i64;
    }
    if e.host_fd < 0 && path == "/proc/self/ns" {
        if e.offset > 0 { return 0; }
        let n = emit_dirent(buf_addr,count,knix_user_ns::inode(fs.scope),1,10,"user");
        if n == 0 { return EINVAL; }
        e.offset = 1;
        return n as i64;
    }
    if e.host_fd < 0 && (path == "/proc" || path == "/proc/self") {
        let names = ["self","fd","task","exe","mountinfo","ns","uid_map","gid_map","setgroups"];
        let limit: u64 = if path == "/proc" { 1 } else { 8 };
        while e.offset < limit {
            let idx = if path == "/proc" { 0 } else { (e.offset as i64)+1 };
            let kind: u8 = if idx == 0 || idx == 3 { 10 } else if idx <= 2 || idx == 5 { 4 } else { 8 };
            let n = emit_dirent(buf_addr+written,count-written,4000+(idx as u64),e.offset+1,kind,names[idx]);
            if n == 0 { return if written > 0 { written as i64 } else { EINVAL }; }
            written += n;
            e.offset += 1;
        }
        return written as i64;
    }
    if e.host_fd < 0 && path == "/proc/self/task" {
        while e.offset < (knix_execution::THREAD_LIMIT as u64) {
            let tid = st.threads.group.entries[e.offset as i64].id;
            if tid > 0 {
                let name = str(tid);
                let n = emit_dirent(buf_addr+written,count-written,5000+(tid as u64),e.offset+1,4,name[..]);
                if n == 0 { return if written > 0 { written as i64 } else { EINVAL }; }
                written += n;
            }
            e.offset += 1;
        }
        return written as i64;
    }
    if e.host_fd < 0 && path == "/proc/self/fd" {
        // Enumerate the Linux descriptor table, never the host process.
        while e.offset < (knix_darwin_fs::MAX_FDS as u64) {
            let pos = e.offset;
            if fs.fds[pos as i64].kind != .Free {
                let name = str(pos);
                let n = emit_dirent(buf_addr+written,count-written,3000+pos,pos+1,10,name[..]);
                if n == 0 { return if written > 0 { written as i64 } else { EINVAL }; }
                written += n;
            }
            e.offset += 1;
        }
        return written as i64;
    }
    let root = knix_darwin_fs::fstr_view(e.guest_path) == "/";
    // The root layer stores only newly created files. Snapshot entries
    // and mount points belong to the guest namespace, not to that layer.
    if root {
        let end = knix_resources::directory_end(files) as u64;
        while e.offset < end {
            let entry, name, next = knix_resources::next_entry(files, knix_resources::DirectoryId {}, e.offset);
            if name.len == 0 { e.offset = end; break; }
            let n = emit_dirent(buf_addr + written, count - written, knix_resources::inode(entry.kind,entry.resource),
                next, if entry.kind == .File { 8 } else { 4 }, name);
            if n == 0 { return if written > 0 { written as i64 } else { EINVAL }; }
            written += n;
            e.offset = next;
        }
        while e.offset < end + (fs.mount_count as u64) {
            let idx = (e.offset - end) as i64;
            let path = knix_darwin_fs::fstr_view(fs.mounts[idx].guest_prefix);
            var direct = path.len > 1;
            for i in path.len { if i > 0 && path[i] == 47 { direct = false; } }
            if direct {
                let _, status = knix_resources::resolve_path(files, knix_resources::DirectoryId {}, path);
                if status != .Found {
                    let n = emit_dirent(buf_addr + written, count - written, 0x5ff000000 + (idx as u64), e.offset+1, 4, path[1..]);
                    if n == 0 { return if written > 0 { written as i64 } else { EINVAL }; }
                    written += n;
                }
            }
            e.offset += 1;
        }
        if e.host_fd < 0 { return written as i64; }
    }
    if e.dir_ptr == 0 {
        let dup_fd = knix_darwin_rt::sys_dup(e.host_fd);
        if dup_fd < 0 { return knix_darwin_rt::last_linux_errno(); }
        let dp = knix_darwin_rt::sys_fdopendir(dup_fd);
        if dp == 0 { let _ = knix_darwin_rt::sys_close(dup_fd); return knix_darwin_rt::last_linux_errno(); }
        e.dir_ptr = dp;
    }
    while written < count {
        // readdir advances even if the caller's remaining buffer is too small.
        if e.pending_dirent == 0 { e.pending_dirent = knix_darwin_rt::sys_readdir(e.dir_ptr); }
        let ent = e.pending_dirent;
        if ent == 0 { break; }
        var hdr: u8[21] = [0; 21];
        let _ = knix_darwin_rt::knix_darwin_read_mem(hdr[0], ent, 21);
        let len = read_le16(hdr[..], 18) as i64;
        if len > 255 { return EINVAL; }
        var name: u8[256] = [0; 256];
        let _ = knix_darwin_rt::knix_darwin_read_mem(name[0], ent + 21, len as u64);
        if root && !knix_ro_mounts::layer_child(fs.root_reserved[..], name[..len]) {
            e.pending_dirent = 0;
            continue;
        }
        let n = emit_dirent(buf_addr + written, count - written, read_le64(hdr[..],0),
            read_le64(hdr[..],8), hdr[20], name[..len]);
        if n == 0 { return if written > 0 { written as i64 } else { EINVAL }; }
        e.pending_dirent = 0;
        written += n;
    }
    return written as i64;
}

fn do_socket(fs: knix_darwin_fs::DarwinFs&, ldom: u64, ltype: u64, proto: u64) -> i64 {
    let dom = (ldom & 0xffffffff) as i32;
    let base_type = (ltype & 0xf) as i32;
    let nonblock = (ltype & 0x800) != 0;
    let cloexec = (ltype & 0x80000) != 0;
    if dom == knix_netlink::FAMILY { return knix_netlink::create(fs,ltype,proto as! i32); }
    if dom == 2 || dom == 10 {
        if fs.net.mode == .Offline { return EAFNOSUPPORT; }
    } else if dom != 1 {
        return EAFNOSUPPORT;
    }
    if base_type != 1 && base_type != 2 { return EOPNOTSUPP; }
    let ddom = if dom == 10 { knix_darwin_rt::D_AF_INET6 } else { dom };
    let slot = knix_darwin_fs::alloc_fd(fs);
    if slot < 0 { return EMFILE; }
    let pod = fs.net.pod.id.len > 0;
    if pod && dom != 2 { return EAFNOSUPPORT; }
    let hfd = knix_darwin_rt::sys_socket(if pod { 1 } else { ddom }, base_type, if pod { 0 } else { proto as i32 });
    if hfd < 0 { return knix_darwin_rt::last_linux_errno(); }
    let _ = knix_darwin_rt::knix_darwin_fcntl_arg(hfd, knix_darwin_rt::D_F_SETFD, 1);
    if nonblock {
        let fl = knix_darwin_rt::knix_darwin_fcntl_arg(hfd, knix_darwin_rt::D_F_GETFL, 0);
        if fl >= 0 {
            let _ = knix_darwin_rt::knix_darwin_fcntl_arg(hfd, knix_darwin_rt::D_F_SETFL,
                fl | knix_darwin_rt::D_O_NONBLOCK);
        }
    }
    fs.fds[slot] = knix_darwin_fs::FdEntry {
        kind: .Socket, host_fd: hfd, flags:2|(ltype&0x800), cloexec: cloexec,
        sock_domain: dom, sock_type: base_type, sock_proto: proto as i32,
    };
    return slot;
}

fn translate_and_check_sockaddr(fs: const knix_darwin_fs::DarwinFs&, laddr: u64, llen: u64,
                                out: u8[:], udp: bool, is_bind: bool, is_dns_out: bool&) -> i64 {
    is_dns_out = false;
    if laddr == 0 || llen < 2 || llen > 128 { return EINVAL; }
    var raw: u8[128] = [0; 128];
    let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0], laddr, llen);
    if fs.net.pod.id.len > 0 { return knix_pod_net::endpoint(fs.net.pod,udp,raw[..llen],true,out,is_bind); }
    let fam = read_le16(raw[..], 0);
    if fam == 2 {
        if llen < 16 { return EINVAL; }
        let port = ((raw[2] as u16) << 8) | raw[3];
        let ip4 = knix_net_policy::ipv4_be(raw[4], raw[5], raw[6], raw[7]);
        if fs.net.mode == .Offline { return ENETUNREACH; }
        let is_lo = (ip4 >> 24) == 127 || (is_bind && ip4 == 0);
        if fs.net.mode == .Loopback && !is_lo { return ENETUNREACH; }
        if !is_bind && fs.net.mode == .Online && fs.net.block_private && !is_lo {
            if knix_net_policy::is_blocked_egress_ipv4(ip4) { return EPERM; }
        }
        if !is_bind && port == 53 { is_dns_out = true; }
        if !is_bind && fs.net.domains.count > 0 && port == 853 { return EPERM; }
        if !is_bind && !knix_darwin_domains::permits(fs.net.domains,2,0,ip4) { return EPERM; }
        for i in 16 { out[i] = raw[i]; }
        out[0] = 16;
        out[1] = knix_darwin_rt::D_AF_INET as u8;
        return 16;
    }
    if fam == 10 {
        if llen < 28 { return EINVAL; }
        let port = ((raw[2] as u16) << 8) | raw[3];
        let hi = knix_net_policy::read_be64(raw[..], 8);
        let lo = knix_net_policy::read_be64(raw[..], 16);
        if fs.net.mode == .Offline { return ENETUNREACH; }
        let is_lo6 = (hi == 0 && lo == 1) || (is_bind && hi == 0 && lo == 0);
        if fs.net.mode == .Loopback && !is_lo6 { return ENETUNREACH; }
        if !is_bind && fs.net.mode == .Online && fs.net.block_private && !is_lo6 {
            if knix_net_policy::is_blocked_egress_ipv6(hi, lo) { return EPERM; }
        }
        if !is_bind && port == 53 { is_dns_out = true; }
        if !is_bind && fs.net.domains.count > 0 && port == 853 { return EPERM; }
        if !is_bind && !knix_darwin_domains::permits(fs.net.domains,10,hi,lo) { return EPERM; }
        for i in 28 { out[i] = raw[i]; }
        out[0] = 28;
        out[1] = knix_darwin_rt::D_AF_INET6 as u8;
        return 28;
    }
    return EAFNOSUPPORT;
}

fn unix_address(fs: const knix_darwin_fs::DarwinFs&, norm: const u8[:], sun: u8[:]) -> i64 {
    var rel: u8[>..] = [];
    let idx = knix_darwin_fs::resolve_mount(fs,norm,rel);
    if idx < 0 || idx != fs.runtime_mount || fs.mounts[idx].read_only { return EACCES; }
    let host = knix_darwin_fs::fstr_view(fs.mounts[idx].host_root);
    if rel[..] == "." || host.len + 1 + rel.len >= 104 { return -36; }
    let len = 2+host.len+1+rel.len+1;
    sun[0] = len as u8;
    sun[1] = knix_darwin_rt::D_AF_UNIX as u8;
    for i in host.len { sun[2+i] = host[i]; }
    sun[2+host.len] = 47;
    for i in rel.len { sun[3+host.len+i] = rel[i]; }
    sun[len-1] = 0;
    return len;
}

fn do_connect(fs: knix_darwin_fs::DarwinFs&, fd: i64, addr_va: u64, addr_len: u64) -> i64 {
    if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
    let e: knix_darwin_fs::FdEntry& = fs.fds[fd];
    if e.kind != .Socket { return ENOTSOCK; }
    if e.sock_domain == knix_netlink::FAMILY { return EOPNOTSUPP; }
    if e.sock_domain == 1 {
        if addr_va == 0 || addr_len < 3 || addr_len > 110 { return EINVAL; }
        var raw: u8[110] = [0; 110];
        let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0], addr_va, addr_len);
        var plen: i64 = 0;
        while plen + 2 < (addr_len as i64) && raw[2 + plen] != 0 { plen += 1; }
        var norm: u8[>..] = [];
        if !knix_darwin_fs::normalize_guest_path(knix_darwin_fs::fstr_view(fs.cwd), raw[2..(2 + plen)], norm) { return ENOENT; }
        if norm[..] == "/run/krun-agent/ssh-agent.sock" {
            if !fs.net.ssh_agent_enabled || fs.net.mode != .Online { return ENOENT; }
            if fs.ssh_active_conns >= knix_ssh_agent::MAX_CONNS { return EAGAIN; }
            if e.host_fd >= 0 { let _ = knix_darwin_rt::sys_close(e.host_fd); }
            fs.fds[fd] = knix_darwin_fs::FdEntry { kind: .SshAgentProxy, host_fd: -1, cloexec: e.cloexec };
            fs.ssh_active_conns += 1;
            return 0;
        }
        if read_le16(raw[..],0) != 1 || plen == 0 { return EINVAL; }
        var sun: u8[106] = [0;106];
        let slen = unix_address(fs,norm[..],sun[..]);
        if slen < 0 { return slen; }
        return if knix_darwin_rt::sys_connect(e.host_fd, sun[0], slen as u32) == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
    }
    var daddr: u8[128] = [0; 128];
    var is_dns = false;
    let dlen = translate_and_check_sockaddr(fs, addr_va, addr_len, daddr[..], e.sock_type == 2, false, is_dns);
    if dlen < 0 { return dlen; }
    if fs.net.pod.id.len > 0 && e.socket_aux < 0 {
        let rc = pod_autobind(fs,fd);
        if rc < 0 { return rc; }
    }
    e.sock_dns_peer = is_dns;
    return if knix_darwin_rt::sys_connect(e.host_fd, daddr[0], dlen as u32) == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
}

fn pod_bind(e: knix_darwin_fs::FdEntry&, daddr: const u8[:], dlen: i64) -> i64 {
    if e.socket_aux >= 0 { return EINVAL; }
    let public_path = knix_pod_net::binding_path(daddr[2..dlen-1],false);
    let local_path = knix_pod_net::binding_path(daddr[2..dlen-1],true);
    var path = str(public_path[..public_path.len-1], ".lock");
    path.push(0);
    let lock = knix_darwin_rt::knix_darwin_openat(knix_darwin_rt::AT_FDCWD,path[0],
        knix_darwin_rt::D_O_RDWR | knix_darwin_rt::D_O_CREAT | knix_darwin_rt::D_O_NOFOLLOW |
        knix_darwin_rt::D_O_CLOEXEC,0x180);
    if lock < 0 { return knix_darwin_rt::last_linux_errno(); }
    if knix_darwin_rt::sys_flock(lock,knix_darwin_rt::D_LOCK_EX | knix_darwin_rt::D_LOCK_NB) != 0 {
        let _ = knix_darwin_rt::sys_close(lock);
        return -98;
    }
    // Only the exclusive owner may replace a pathname left behind after a crash.
    let _ = knix_darwin_rt::sys_unlinkat(knix_darwin_rt::AT_FDCWD,public_path[0],0);
    let _ = knix_darwin_rt::sys_unlinkat(knix_darwin_rt::AT_FDCWD,local_path[0],0);
    if knix_darwin_rt::sys_bind(e.host_fd,daddr[0],dlen as u32) != 0 {
        let err = knix_darwin_rt::last_linux_errno();
        let _ = knix_darwin_rt::sys_close(lock);
        return err;
    }
    e.socket_aux = lock;
    return 0;
}

fn pod_autobind(fs: knix_darwin_fs::DarwinFs&, fd: i64, local: bool = false) -> i64 {
    let e: knix_darwin_fs::FdEntry& = fs.fds[fd];
    var addr: u8[128] = [0;128];
    for i in 16384 {
        let n = knix_pod_net::encode(fs.net.pod,e.sock_type == 2,32768+i,true,addr[..],local);
        if n < 0 { return n; }
        let rc = pod_bind(e,addr[..],n);
        if rc != -98 { return rc; }
    }
    return -98;
}

fn do_bind(fs: knix_darwin_fs::DarwinFs&, fd: i64, addr_va: u64, addr_len: u64) -> i64 {
    if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
    let e: const knix_darwin_fs::FdEntry& = fs.fds[fd];
    if e.kind != .Socket { return ENOTSOCK; }
    if e.sock_domain == 1 {
        if addr_len < 3 || addr_len > 110 || !guest_ptr_ok(addr_va,addr_len) { return EINVAL; }
        var raw: u8[110] = [0;110];
        let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0],addr_va,addr_len);
        if read_le16(raw[..],0) != 1 || raw[2] == 0 { return EINVAL; }
        var end: i64 = 2;
        while end < (addr_len as i64) && raw[end] != 0 { end += 1; }
        var norm: u8[>..] = [];
        if !knix_darwin_fs::normalize_guest_path(knix_darwin_fs::fstr_view(fs.cwd),raw[2..end],norm) { return EINVAL; }
        var sun: u8[106] = [0;106];
        let slen = unix_address(fs,norm[..],sun[..]);
        if slen < 0 { return slen; }
        if knix_darwin_rt::sys_bind(e.host_fd,sun[0],slen as u32) != 0 { return knix_darwin_rt::last_linux_errno(); }
        knix_darwin_fs::fstr_set(fs.fds[fd].guest_path,norm[..]);
        return 0;
    }
    var daddr: u8[128] = [0; 128];
    var is_dns = false;
    let dlen = translate_and_check_sockaddr(fs, addr_va, addr_len, daddr[..], e.sock_type == 2, true, is_dns);
    if dlen < 0 { return dlen; }
    if fs.net.pod.id.len > 0 {
        if dlen == 0 { return pod_autobind(fs,fd,daddr[0] == 1); }
        return pod_bind(fs.fds[fd],daddr[..],dlen);
    }
    return if knix_darwin_rt::sys_bind(e.host_fd, daddr[0], dlen as u32) == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
}

fn wait_timeout(time: u64) -> i32, i64 {
    var ts: u8[16] = [0;16];
    var ms: i32 = -1;
    if time != 0 {
        if !guest_ptr_ok(time,16) { return 0, EFAULT; }
        let _ = knix_darwin_rt::knix_darwin_read_mem(ts[0],time,16);
        let sec = read_le64(ts[..],0) as! i64;
        let ns = read_le64(ts[..],8) as! i64;
        if sec < 0 || ns < 0 || ns >= 1000000000 { return 0, EINVAL; }
        ms = min(2147483647,min(sec,2147484)*1000+(ns+999999)/1000000) as i32;
    }
    return ms, 0;
}

fn remaining_timeout(time: u64, deadline: i64, original_ms: i32) {
    var ts: u8[16] = [0;16];
    if time != 0 {
        let left = max(0,deadline-knix_darwin_rt::monotonic_ms());
        // Rounding up for host poll must never increase the guest timeout.
        if left >= original_ms { return; }
        knix_darwin_fs::put_le64(ts[..],0,(left/1000) as u64);
        knix_darwin_fs::put_le64(ts[..],8,((left%1000)*1000000) as u64);
        let _ = knix_darwin_rt::checked_copyout(time,ts[..]);
    }
}

// Linux ppoll counts array entries, including duplicates. Only send
// host-backed entries to Darwin and keep the guest order for copyout.
fn poll_list(st: GuestState&, fs: knix_darwin_fs::DarwinFs&, addr: u64, count: u64,
             time: u64, mask: u64, mask_size: u64) -> i64 {
    let ctx: knix_darwin_threads::Context& = st.threads.slots[st.threads.current];
    let resumed = ctx.polling;
    ctx.polling = false;
    let ms, problem = wait_timeout(time);
    if problem != 0 { return problem; }
    let saved = ctx.blocked;
    defer { ctx.blocked = saved; }
    if mask != 0 {
        if mask_size != 8 { return EINVAL; }
        if !guest_ptr_ok(mask,8) { return EFAULT; }
        var bits: u8[8] = [0;8];
        let _ = knix_darwin_rt::knix_darwin_read_mem(bits[0],mask,8);
        ctx.blocked = knix_execution::signal_mask_after(saved,read_le64(bits[..],0),2);
    }
    let n = (count&0xffffffff) as i64;
    if n > knix_darwin_fs::MAX_FDS { return EINVAL; }
    let bytes = (n*8) as u64;
    if !guest_ptr_ok(addr,bytes) { return EFAULT; }
    var raw: u8[>..] = [];
    raw.resize(n*8,0);
    if n > 0 { let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0],addr,bytes); }
    var host: knix_darwin_rt::DarwinPollFd[>..] = [];
    // Darwin can report only the last duplicate pollfd. Combine
    // interests per guest fd and distribute readiness per list entry.
    var index: u16[knix_darwin_fs::MAX_FDS] = [0;knix_darwin_fs::MAX_FDS];
    var slots: u16[>..] = [];
    slots.resize(n,0);
    var results: u16[>..] = [];
    results.resize(n,0);
    var ready: i64 = 0;
    for i in n {
        let fd = read_le32(raw[..],8*i) as! i32 as i64;
        if fd < 0 { continue; }
        let events = read_le16(raw[..],8*i+4);
        if fd >= fs.fds.len || fs.fds[fd].kind == .Free { results[i] = 32; }
        else {
            let entry: const knix_darwin_fs::FdEntry& = fs.fds[fd];
            if entry.kind == .Counter {
                results[i] = events & (knix_darwin_events::ready(fs.fds[entry.event_root].counter) as u16);
            } else if entry.host_fd >= 0 {
                if index[fd] == 0 {
                    host.push(knix_darwin_rt::DarwinPollFd {fd:entry.host_fd,events:events as! i16});
                    index[fd] = host.len as u16;
                } else {
                    host[(index[fd] as i64)-1].events |= events as! i16;
                }
                slots[i] = index[fd];
            } else if entry.kind == .DevNull || entry.kind == .DevZero || entry.kind == .DevFull ||
                      entry.kind == .SnapshotFile || entry.kind == .VirtualText || entry.kind == .StdInSnapshot {
                results[i] = events & 0x145; // POLLIN, POLLOUT and normal read/write
            }
        }
        if results[i] != 0 { ready += 1; }
    }
    ctx.polling = resumed;
    let sig_slice, sig_hit = signal_wait_slice(st);
    if sig_hit { ctx.polling = false; return EINTR; }
    var slice = knix_darwin_events::slice_ms(st.threads,ms);
    if sig_slice >= 0 && (slice < 0 || slice > sig_slice) { slice = sig_slice; }
    let wait = if ready != 0 { 0 } else { slice };
    let used = host.len;
    if used != 0 || wait != 0 {
        if used == 0 { host.push(knix_darwin_rt::DarwinPollFd {}); }
        let rc = knix_darwin_rt::sys_poll(host[0],used as u32,wait);
        if rc < 0 { return knix_darwin_rt::last_linux_errno(); }
        if rc > 0 {
            for i in n {
                if slots[i] == 0 { continue; }
                let bits = host[(slots[i] as i64)-1].revents as! u16;
                // ERR, HUP and NVAL are always returned, even with events=0.
                results[i] = bits & (read_le16(raw[..],8*i+4) | 0x38);
                if results[i] != 0 { ready += 1; }
            }
        }
    }
    if ready == 0 {
        knix_darwin_events::retry(st.threads);
        if ctx.polling { return 0; }
    }
    // Never overwrite fd/events or expose an intermediate empty round.
    for i in n {
        let off = i*8+6;
        if read_le16(raw[..],off) == results[i] { continue; }
        knix_darwin_fs::put_le16(raw[..],off,results[i]);
        if !knix_darwin_rt::checked_copyout(addr+(off as u64),raw[off..off+2]) { return EFAULT; }
    }
    if ms > 0 { remaining_timeout(time,ctx.poll_end,ms); }
    return ready;
}

// Linux pselect6 uses arrays of 64-bit words. Preserve the input sets
// through cooperative retries and count ready bits, not descriptors.
fn select_sets(st: GuestState&, fs: knix_darwin_fs::DarwinFs&, nfds: i64,
               rd: u64, wr: u64, ex: u64, time: u64, sig: u64) -> i64 {
    let ctx: knix_darwin_threads::Context& = st.threads.slots[st.threads.current];
    let resumed = ctx.polling;
    ctx.polling = false;
    if nfds < 0 { return EINVAL; }
    let count = min(nfds,knix_darwin_fs::MAX_FDS);
    let bytes = ((count+63)/64)*8;
    let addresses = [rd,wr,ex];
    var input: u8[96] = [0;96];
    var output: u8[96] = [0;96];
    let ms, problem = wait_timeout(time);
    if problem != 0 { return problem; }
    let saved = ctx.blocked;
    defer { ctx.blocked = saved; }
    if sig != 0 {
        if !guest_ptr_ok(sig,16) { return EFAULT; }
        var arg: u8[16] = [0;16];
        let _ = knix_darwin_rt::knix_darwin_read_mem(arg[0],sig,16);
        let mask = read_le64(arg[..],0);
        if mask != 0 {
            if read_le64(arg[..],8) != 8 { return EINVAL; }
            if !guest_ptr_ok(mask,8) { return EFAULT; }
            let _ = knix_darwin_rt::knix_darwin_read_mem(arg[0],mask,8);
            ctx.blocked = knix_execution::signal_mask_after(saved,read_le64(arg[..],0),2);
        }
    }
    for j in 3 {
        if addresses[j] == 0 || bytes == 0 { continue; }
        if !guest_ptr_ok(addresses[j],bytes as u64) { return EFAULT; }
        let _ = knix_darwin_rt::knix_darwin_read_mem(input[j*32],addresses[j],bytes as u64);
    }
    var pfds: knix_darwin_rt::DarwinPollFd[256] = [knix_darwin_rt::DarwinPollFd {};256];
    var slots: i64[256] = [0;256];
    var n: i64 = 0;
    var immediate = false;
    for fd in count {
        let bit = (1 as u8) << (fd%8);
        var events: i16 = 0;
        if (input[fd/8]&bit)!=0 { events |= 1; }
        if (input[32+fd/8]&bit)!=0 { events |= 4; }
        if (input[64+fd/8]&bit)!=0 { events |= 2; }
        if events == 0 { continue; }
        let e: const knix_darwin_fs::FdEntry& = fs.fds[fd];
        if e.kind == .Free { return EBADF; }
        if e.kind == .Counter {
            if (knix_darwin_events::ready(fs.fds[e.event_root].counter) & (events as u32)) != 0 { immediate=true; }
        } else if e.host_fd < 0 { return -95; }
        slots[n] = fd;
        pfds[n] = knix_darwin_rt::DarwinPollFd {fd:e.host_fd,events:events};
        n++;
    }
    ctx.polling = resumed;
    let slice = knix_darwin_events::slice_ms(st.threads,ms);
    let rc = knix_darwin_rt::sys_poll(pfds[0],n as u32,if immediate { 0 } else { slice });
    if rc < 0 { return knix_darwin_rt::last_linux_errno(); }
    var total: i64 = 0;
    for i in n {
        let fd = slots[i];
        let e: const knix_darwin_fs::FdEntry& = fs.fds[fd];
        let ready = if e.kind == .Counter { knix_darwin_events::ready(fs.fds[e.event_root].counter) as i16 } else { pfds[i].revents };
        if (ready&32)!=0 { return EBADF; }
        let bit = (1 as u8) << (fd%8);
        // POLLHUP is readable EOF. POLLERR wakes both readers and writers.
        let masks = [25,12,2];
        for j in 3 {
            let idx = j*32+fd/8;
            if (input[idx]&bit)!=0 && (ready&masks[j])!=0 {
                output[idx] |= bit;
                total++;
            }
        }
    }
    if total == 0 {
        knix_darwin_events::retry(st.threads);
        if ctx.polling { return 0; }
    }
    for j in 3 {
        if addresses[j]!=0 && bytes>0 && !knix_darwin_rt::checked_copyout(addresses[j],output[j*32..j*32+bytes]) { return EFAULT; }
    }
    remaining_timeout(time,ctx.poll_end,ms);
    return total;
}

// Linux arm64 flock is 32 bytes (type, whence, padding, start, length, pid).
// Darwin uses a 24-byte flock (start, length, pid, type, whence).
fn file_record_lock(fd: i32, cmd: u64, addr: u64) -> i64 {
    if !guest_ptr_ok(addr,32) { return EFAULT; }
    var guest: u8[32] = [0;32];
    var host: u8[24] = [0;24];
    let _ = knix_darwin_rt::knix_darwin_read_mem(guest[0],addr,32);
    let kind = read_le16(guest[..],0);
    if kind > 2 || (cmd == 5 && kind == 2) || read_le16(guest[..],2) > 2 { return EINVAL; }
    for i in 16 { host[i] = guest[8+i]; }
    host[20] = if kind == 0 { 1 } else if kind == 1 { 3 } else { 2 };
    host[22] = guest[2];
    // F_GETLK, F_SETLK, F_SETLKW are 5..7 on Linux and 7..9 on Darwin.
    if knix_darwin_rt::knix_darwin_fcntl_lock(fd,(cmd+2) as i32,host[0]) < 0 {
        return knix_darwin_rt::last_linux_errno();
    }
    if cmd == 5 {
        guest[0] = if host[20] == 1 { 0 } else if host[20] == 3 { 1 } else { 2 };
        if guest[0] != 2 {
            guest[2] = host[22];
            for i in 20 { guest[8+i] = host[i]; }
        }
        let _ = knix_darwin_rt::knix_darwin_write_mem(addr,guest[0],32);
    }
    return 0;
}

fn guest_ptr_ok(addr: u64, len: u64) -> bool {
    if len == 0 { return true; }
    if addr < 0x100000000 { return false; }
    return addr <= 0xffffffffffffffff - len;
}

// The Linux guest uses Darwin's 16 KiB page size. Return only bit 0,
// never the additional host page flags, and never inspect host mappings.
fn resident_pages(m: const knix_execution::ImageMappings&, addr: u64, size: u64, out: u64) -> i64 {
    if (addr&(PAGE_SIZE-1)) != 0 { return EINVAL; }
    if size == 0 { return 0; }
    if !knix_execution::owns_span(m,addr,size) { return ENOMEM; }
    let pages = (size-1)/PAGE_SIZE+1;
    if !knix_execution::owns_span(m,out,pages) { return EFAULT; }
    var vec: u8[512] = [0;512];
    var offset: u64 = 0;
    while offset < pages {
        let n = min(pages-offset,512);
        if knix_darwin_rt::sys_mincore(addr+offset*PAGE_SIZE,n*PAGE_SIZE,vec[0]) != 0 {
            return knix_darwin_rt::last_linux_errno();
        }
        for i in n as i64 { vec[i] &= 1; }
        if !knix_darwin_rt::checked_copyout(out+offset,vec[..n as i64]) { return EFAULT; }
        offset += n;
    }
    return 0;
}

fn netlink_name(addr: u64, size: u64, port: u32, groups: u32) -> i64 {
    if !guest_ptr_ok(size,4) { return EFAULT; }
    var len: u8[4] = [0;4];
    let _ = knix_darwin_rt::knix_darwin_read_mem(len[0],size,4);
    let n = min(12,read_le32(len[..],0) as i64);
    var raw: u8[12] = [0;12];
    knix_linux_netlink::address(raw[..],port,groups);
    knix_darwin_fs::put_le32(len[..],0,12);
    if n > 0 && (!guest_ptr_ok(addr,n as u64) || !knix_darwin_rt::checked_copyout(addr,raw[..n])) { return EFAULT; }
    return if knix_darwin_rt::checked_copyout(size,len[..]) { 0 } else { EFAULT };
}

fn netlink_destination(addr: u64, size: u64) -> i64 {
    if addr == 0 { return 0; }
    if size < 12 { return EINVAL; }
    if !guest_ptr_ok(addr,12) { return EFAULT; }
    var raw: u8[12] = [0;12];
    let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0],addr,12);
    if read_le16(raw[..],0)!=16 { return EINVAL; }
    return if read_le64(raw[..],4)==0 { 0 } else { EPERM };
}

// Marshal guest iovecs into one local message so packet boundaries survive.
// Never forward a guest msghdr, addresses or descriptor numbers to Darwin.
fn socket_message(st: const GuestState&, fs: knix_darwin_fs::DarwinFs&, fd: i64, addr: u64, flags: u64, send: bool) -> i64 {
    if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind == .Free { return EBADF; }
    let e: const knix_darwin_fs::FdEntry& = fs.fds[fd];
    if e.kind != .Socket { return ENOTSOCK; }
    let netlink = e.sock_domain == knix_netlink::FAMILY;
    // Chromium reads ICE datagrams with recvmsg. Only support local UDP
    // here. Forwarding or DNS-aware sockets require a different peer policy.
    let udp = !send && e.sock_type == 2 && (e.sock_domain == 2 || e.sock_domain == 10) &&
        fs.net.mode == .Loopback && fs.net.pod.id.len == 0;
    let pod_udp = send && e.sock_type == 2 && e.sock_domain == 2 && fs.net.pod.id.len > 0;
    if e.sock_domain != 1 && !netlink && !udp && !pod_udp { return EAFNOSUPPORT; }
    if !guest_ptr_ok(addr,56) { return EFAULT; }
    var header: u8[56] = [0;56];
    let _ = knix_darwin_rt::knix_darwin_read_mem(header[0],addr,56);
    let name_addr = read_le64(header[..],0);
    let name_len = read_le32(header[..],8) as u64;
    if send && name_len != 0 {
        if !netlink && !pod_udp { return -95; }
        if netlink {
            let err = netlink_destination(name_addr,name_len);
            if err != 0 { return err; }
        }
    }
    let ctl_addr = read_le64(header[..],32);
    let ctl_len = read_le64(header[..],40);
    if ctl_len != 0 && !guest_ptr_ok(ctl_addr,ctl_len) { return EFAULT; }
    if pod_udp && ctl_len != 0 { return -95; }
    var ctl = knix_darwin_rt::DarwinControl {};
    if send && ctl_len > 0 {
        if !e.local_pair { return -95; }
        let err = knix_darwin_rights::encode(fs,ctl_addr,ctl_len,ctl);
        if err != 0 { return err; }
    }
    if (flags & ~(if send { 0x4040 as u64 } else { 0x40000042 as u64 })) != 0 { return -95; }
    let iov = read_le64(header[..],16);
    let count = read_le64(header[..],24);
    if count > 1024 { return -90; }
    if !guest_ptr_ok(iov,count*16) { return EFAULT; }
    var entries: u8[>..] = [];
    entries.resize((count*16) as i64,0);
    if count > 0 { let _ = knix_darwin_rt::knix_darwin_read_mem(entries[0],iov,count*16); }
    var len: u64 = 0;
    let max_bytes: u64 = if pod_udp { 65507 } else { 1048576 };
    for i in count as i64 {
        let bytes = read_le64(entries[..],16*i+8);
        if bytes > max_bytes-len { return -90; }
        if !guest_ptr_ok(read_le64(entries[..],16*i),bytes) { return EFAULT; }
        len += bytes;
    }
    var data: u8[>..] = [];
    let prefix = packet_prefix(e);
    data.resize((len+1) as i64+prefix,0);
    let mode: i32 = if (flags&64) != 0 { 128 } else { 0 };
    var offset: i64 = 0;
    if send {
        if prefix != 0 { stamp_packet(st,fs,data[..]); }
        for i in count as i64 {
            let bytes = read_le64(entries[..],16*i+8);
            if bytes == 0 { continue; }
            let _ = knix_darwin_rt::knix_darwin_read_mem(data[prefix+offset],read_le64(entries[..],16*i),bytes);
            offset += bytes as i64;
        }
        if netlink { return knix_netlink::request(fs,fd,guest_pid(st) as u32,data[..offset]); }
        if pod_udp {
            if name_addr != 0 && name_len > 0 {
                var daddr: u8[128] = [0;128];
                var is_dns = false;
                let dlen = translate_and_check_sockaddr(fs,name_addr,name_len,daddr[..],true,false,is_dns);
                if dlen < 0 { return dlen; }
                if fs.fds[fd].socket_aux < 0 {
                    let rc = pod_autobind(fs,fd);
                    if rc < 0 { return rc; }
                }
                fs.fds[fd].sock_dns_peer = is_dns;
                let r = knix_darwin_rt::sys_sendto(fs.fds[fd].host_fd,data[0],len,mode,daddr[0],dlen as u32);
                return if r < 0 { knix_darwin_rt::last_linux_errno() } else { r };
            }
            let r = knix_darwin_rt::sys_send(fs.fds[fd].host_fd,data[0],len,mode);
            return if r < 0 { knix_darwin_rt::last_linux_errno() } else { r };
        }
        if ctl.len != 0 {
            let sent = knix_darwin_rights::transmit(fs,e.host_fd,data[0],len+(prefix as u64),mode,ctl);
            return if sent < 0 { sent } else { sent-prefix };
        }
        let n = knix_darwin_rt::sys_send(e.host_fd,data[0],len+(prefix as u64),mode);
        return if n < 0 { knix_darwin_rt::last_linux_errno() } else { n-prefix };
    }
    let cap = if e.sock_type == 1 { len } else { len+1+(prefix as u64) };
    let recv_flags = mode | ((flags&2) as i32);
    var peer: u8[128] = [0;128];
    var peer_len: u32 = 128;
    let received = if udp {
        knix_darwin_rt::sys_recvfrom(e.host_fd,data[0],cap,recv_flags,peer[0],peer_len)
    } else if e.local_pair {
        ctl.len = 1024;
        knix_darwin_rt::unix_msg(e.host_fd,data[0],cap,recv_flags,ctl,0)
    } else { knix_darwin_rt::sys_recv(e.host_fd,data[0],cap,recv_flags) };
    if received < 0 { return knix_darwin_rt::last_linux_errno(); }
    if udp {
        if e.sock_domain == 2 {
            if peer_len != 16 || peer[1] != 2 || peer[4] != 127 { return EACCES; }
        } else {
            if peer_len != 28 || peer[1] != 30 || read_le64(peer[..],8) != 0 ||
               knix_net_policy::read_be64(peer[..],16) != 1 { return EACCES; }
        }
        knix_darwin_fs::put_le16(peer[..],0,e.sock_domain as u16);
    }
    if received < prefix { return EIO; }
    let n = received-prefix;
    for i in count as i64 {
        let bytes = min(read_le64(entries[..],16*i+8),(n-offset) as u64);
        if bytes == 0 { continue; }
        let _ = knix_darwin_rt::knix_darwin_write_mem(read_le64(entries[..],16*i),data[prefix+offset],bytes);
        offset += bytes as i64;
    }
    if udp && read_le64(header[..],0)!=0 {
        let amount = min(read_le32(header[..],8),peer_len);
        if amount != 0 && !knix_darwin_rt::checked_copyout(read_le64(header[..],0),peer[..amount]) { return EFAULT; }
        knix_darwin_fs::put_le32(header[..],8,peer_len);
    } else if netlink && read_le64(header[..],0)!=0 {
        let err = netlink_name(read_le64(header[..],0),addr+8,0,0);
        if err != 0 { return err; }
        knix_darwin_fs::put_le32(header[..],8,12);
    } else { knix_darwin_fs::put_le32(header[..],8,0); }
    var used: u64 = 0;
    if prefix != 0 && e.passcred {
        var cred: u8[32] = [0;32];
        used = min(32,ctl_len);
        if used < 28 { ctl.flags |= 0x20; }
        if used < 16 { used = 0; }
        knix_darwin_fs::put_le64(cred[..],0,min(28,used));
        knix_darwin_fs::put_le32(cred[..],8,1);
        knix_darwin_fs::put_le32(cred[..],12,2);
        for i in 12 { cred[16+i] = data[i]; }
        if st.pids.init != 0 {
            let sender = knix_pid_ns::visible(st.pids,read_le32(data[..],0) as i32);
            knix_darwin_fs::put_le32(cred[..],16,if read_le32(data[..],12) != (st.pids.init as u32) &&
                read_le32(data[..],16) != (st.pids.init as u32) { 0 } else { sender as u64 });
        }
        if fs.scope.depth != 0 {
            let uid = if read_le32(data[..],4)==st.mapped_user.uid { st.creds.user.real } else { knix_user_ns::OVERFLOW };
            let gid = if read_le32(data[..],8)==st.mapped_user.gid { st.creds.group.real } else { knix_user_ns::OVERFLOW };
            knix_darwin_fs::put_le32(cred[..],20,uid);
            knix_darwin_fs::put_le32(cred[..],24,gid);
        }
        if used != 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(ctl_addr,cred[0],used); }
    }
    let filled, extra_flags = knix_darwin_rights::decode(fs,ctl,ctl_addr+used,ctl_len-used,(flags&0x40000000)!=0);
    knix_darwin_fs::put_le64(header[..],40,used+filled);
    knix_darwin_fs::put_le32(header[..],48,extra_flags | (if n > offset { 32 } else { 0 }));
    let _ = knix_darwin_rt::knix_darwin_write_mem(addr,header[0],56);
    return offset;
}

fn install_filter(st: GuestState&, flags: u64, ptr: u64) -> i64 {
    if flags > 1 { return EINVAL; }
    if !guest_ptr_ok(ptr,16) { return EFAULT; }
    var raw: u8[16] = [0;16];
    let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0],ptr,16);
    let count = read_le16(raw[..],0) as i64;
    let src = read_le64(raw[..],8);
    if count == 0 || count > knix_filter::LIMIT { return EINVAL; }
    let size = (count*8) as u64;
    if !guest_ptr_ok(src,size) { return EFAULT; }
    var bytes: u8[>..] = [];
    bytes.resize(count*8,0);
    let _ = knix_darwin_rt::knix_darwin_read_mem(bytes[0],src,size);
    var program: u64[>..] = [];
    for i in count { program.push(read_le64(bytes[..],i*8)); }
    let head = st.threads.slots[st.threads.current].filter_head;
    if flags == 1 {
        for i in knix_execution::THREAD_LIMIT {
            let tid = st.threads.group.entries[i].id;
            if tid != 0 && !knix_filter::ancestor(st.filters,st.threads.slots[i].filter_head,head) { return tid; }
        }
    }
    let id = knix_filter::append_filter(st.filters,head,program[..]);
    if id < 0 { return id; }
    for i in knix_execution::THREAD_LIMIT {
        if i == st.threads.current || (flags == 1 && st.threads.group.entries[i].id != 0) {
            st.threads.slots[i].filter_head = id;
        }
    }
    return 0;
}

// Darwin and Linux assign different numbers to user signals. Each fork
// family has private shared mailboxes, indexed by Darwin PID (1..99999).
// Byte zero denotes membership. Standard signals coalesce while blocked.
fn member(st: GuestState&, pid: i64) -> u64 {
    if st.family == 0 || pid <= 0 || pid >= PID_LIMIT { return 0; }
    return st.family + (pid as u64)*(SIGNAL_SLOTS as u64);
}

fn register_member(st: GuestState&, pid: i64) -> u64 {
    let slot = member(st,pid);
    var flag: u8 = 1;
    if slot != 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(slot,flag,1); }
    return slot;
}

fn forget_member(st: GuestState&, pid: i64) {
    for i in st.terminal_members.len {
        if st.terminal_members[i].pid == pid { st.terminal_members[i] = TerminalMember {}; }
    }
    let slot = member(st,pid);
    var empty: u8[SIGNAL_SLOTS] = [0;SIGNAL_SLOTS];
    if slot != 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(slot,empty[0],SIGNAL_SLOTS as u64); }
}

fn routed_signal(sig: i64) -> bool {
    return sig == 1 || sig == 2 || sig == 3 || sig == 10 || sig == 12 || sig == 15 || sig == 23;
}

fn incoming(st: GuestState&) -> i64 {
    if st.inbox == 0 { return 0; }
    // Host fork gives each guest its own parent. Reparenting queues the
    // configured Linux signal once, including while the guest blocks it.
    if st.death_parent > 0 && knix_darwin_rt::sys_getppid() != st.death_parent {
        st.death_parent = 0;
        var mark: u8 = 1;
        let _ = knix_darwin_rt::knix_darwin_write_mem(st.inbox + (st.death_signal as u64),mark,1);
    }
    var pending: u8[SIGNAL_SLOTS] = [0;SIGNAL_SLOTS];
    let _ = knix_darwin_rt::knix_darwin_read_mem(pending[0],st.inbox,SIGNAL_SLOTS as u64);
    let blocked = st.threads.slots[st.threads.current].blocked;
    for sig in pending.len {
        if sig > 0 && pending[sig] != 0 && (blocked & ((1 as u64) << (sig-1))) == 0 { return sig; }
    }
    return 0;
}

// Only invoke non-SA_SIGINFO handlers. SA_SIGINFO handlers expect a full
// rt_sigframe (siginfo + ucontext); glibc handlers with restorer == 0 use
// the runtime's rt_sigreturn veneer at st.stub_va + 16.
fn can_deliver_async(st: const GuestState&, sig: i64) -> bool {
    return st.actions.handlers[sig] > 1 && (st.actions.flags[sig] & 4) == 0;
}

// Reap once and retain the status until the Linux caller consumes it.
fn child_ready(st: GuestState&) -> bool {
    if st.child_pid == 0 && can_deliver_async(st, 17) {
        var status: i32 = 0;
        let pid = knix_darwin_rt::sys_waitpid(-1,status,1);
        if pid > 0 {
            forget_member(st,pid);
            st.child_pid = pid;
            st.child_status = status;
            st.child_pending = true;
        }
    }
    return st.child_pending && (st.threads.slots[st.threads.current].blocked & 65536) == 0;
}

fn signal_wait_slice(st: GuestState&) -> i32, bool {
    if st.alarm.delivery_tid != 0 { return -1, false; }
    let ctx: const knix_darwin_threads::Context& = st.threads.slots[st.threads.current];
    if incoming(st) != 0 || child_ready(st) { return 0, true; }
    if st.alarm.expires != 0 && (ctx.blocked & 8192) == 0 {
        let left = st.alarm.expires - knix_darwin_rt::monotonic_ms();
        if left <= 0 { return 0, true; }
        return min(50, left) as! i32, false;
    }
    if st.threads.group.active == 1 && (st.family != 0 || can_deliver_async(st, 17)) {
        return 50, false;
    }
    return -1, false;
}

// Linux arm64 rt_sigframe: 128-byte siginfo followed by ucontext;
// mcontext is 16-byte aligned at ucontext+176. This adapter accepts
// only a synchronous SIGSYS handler in the program's own text segment.
fn deliver_syscall_trap(st: GuestState&, r: knix_darwin_rt::DarwinRegs&, action: u32) -> bool {
    let slot = st.threads.current;
    let frame: knix_darwin_threads::TrapFrame& = st.threads.traps[slot];
    let handler = st.actions.handlers[31];
    let mask = st.threads.slots[slot].blocked;
    if frame.address != 0 || (mask&(1<<30)) != 0 || (st.actions.flags[31]&4)==0 ||
       handler < st.text_start || handler >= st.text_end || (handler&3)!=0 || r.sp < 4704 { return false; }
    let addr = align_down(r.sp-4704,16);
    if !guest_ptr_ok(addr,4704) { return false; }
    var data: u8[4704] = [0;4704];
    knix_darwin_fs::put_le32(data[..],0,31);
    knix_darwin_fs::put_le32(data[..],4,action&65535);
    knix_darwin_fs::put_le32(data[..],8,1);
    knix_darwin_fs::put_le64(data[..],16,r.pc);
    knix_darwin_fs::put_le32(data[..],24,r.x[8]);
    knix_darwin_fs::put_le32(data[..],28,0xc00000b7);
    knix_darwin_fs::put_le32(data[..],152,2);
    knix_darwin_fs::put_le64(data[..],168,mask);
    for i in 31 { knix_darwin_fs::put_le64(data[..],312+i*8,if i == 18 { r.wide[3] } else { r.x[i] }); }
    knix_darwin_fs::put_le64(data[..],560,r.sp);
    knix_darwin_fs::put_le64(data[..],568,r.pc);
    knix_darwin_fs::put_le64(data[..],576,r.nzcv);
    knix_darwin_fs::put_le32(data[..],592,0x46508001);
    knix_darwin_fs::put_le32(data[..],596,528);
    for i in 64 { knix_darwin_fs::put_le64(data[..],608+i*8,r.q[i]); }
    for i in 10 {
        let begin = i*512;
        if !knix_darwin_rt::checked_copyout(addr+(begin as u64),data[begin..min(data.len,begin+512)]) { return false; }
    }
    knix_darwin_threads::save(frame.saved,r);
    frame.saved.blocked = mask;
    frame.address = addr;
    st.threads.slots[slot].blocked = mask | st.actions.masks[31] | (1<<30);
    r.sp = addr;
    r.pc = handler;
    r.x[1] = addr;
    r.x[2] = addr+128;
    r.x[30] = st.stub_va+16;
    return true;
}

fn copy_socket_address(fs: knix_darwin_fs::DarwinFs&, fd: i64, daddr: u8[:], length: u32,
                       a1: u64, a2: u64) -> i64 {
    if length > 128 { return EINVAL; }
    if !guest_ptr_ok(a1,128) || !guest_ptr_ok(a2,4) { return EFAULT; }
    var dlen = length;
    if fs.net.pod.id.len > 0 && fs.fds[fd].sock_domain == 2 {
        var inet: u8[16] = [0;16];
        let _ = knix_pod_net::peer(fs.net.pod,fs.fds[fd].sock_type == 2,daddr[..dlen],inet[..]);
        for i in 16 { daddr[i] = inet[i]; }
        daddr[1] = 2; dlen = 16;
    }
    let dfam = daddr[1];
    let lfam: u16 = if dfam == 30 { 10 } else { dfam };
    knix_darwin_fs::put_le16(daddr[..], 0, lfam);
    var ulen: u8[4] = [0; 4];
    let _ = knix_darwin_rt::knix_darwin_read_mem(ulen[0], a2, 4);
    let cap = read_le32(ulen[..], 0);
    let cp = min(cap, dlen) as u64;
    if cp > 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(a1, daddr[0], cp); }
    knix_darwin_fs::put_le32(ulen[..], 0, dlen);
    let _ = knix_darwin_rt::knix_darwin_write_mem(a2, ulen[0], 4);
    return 0;
}

fn positioned_vector(fs: const knix_darwin_fs::DarwinFs&, fd: i64, ptr: u64, count: u64,
                     offset: i64, writing: bool) -> i64 {
    if fd < 0 || fd >= fs.fds.len || fs.fds[fd].kind == .Free { return EBADF; }
    let e: const knix_darwin_fs::FdEntry& = fs.fds[fd];
    if e.kind != .HostFile { return ESPIPE; }
    if writing && e.read_only { return EBADF; }
    if count > 1024 || offset < 0 { return EINVAL; }
    if !guest_ptr_ok(ptr,count*16) { return EFAULT; }
    // Capture the iovecs before scattering, including when the output
    // overlaps the iovec table. Preserve atomicity with one host call.
    var vectors: u8[>..] = [];
    if count == 0 { return 0; }
    vectors.resize((count*16) as i64,0);
    let _ = knix_darwin_rt::knix_darwin_read_mem(vectors[0],ptr,count*16);
    var data: u8[>..] = [];
    for i in (count as i64) {
        let base = read_le64(vectors[..],i*16);
        let len = read_le64(vectors[..],i*16+8);
        if len > 0x7ffff000 { return EINVAL; }
        let n = min(len as i64,1048576-data.len);
        if n == 0 { continue; }
        if !guest_ptr_ok(base,n as u64) { return EFAULT; }
        let pos = data.len;
        data.resize(pos+n,0);
        if writing { let _ = knix_darwin_rt::knix_darwin_read_mem(data[pos],base,n as u64); }
    }
    if data.len == 0 { return 0; }
    let result = if writing { knix_darwin_rt::sys_pwrite(e.host_fd,data[0],data.len as u64,offset) }
                 else { knix_darwin_rt::sys_pread(e.host_fd,data[0],data.len as u64,offset) };
    if result < 0 { return knix_darwin_rt::last_linux_errno(); }
    if !writing {
        var pos: i64 = 0;
        for i in (count as i64) {
            if pos >= result { break; }
            let base = read_le64(vectors[..],i*16);
            let n = min(read_le64(vectors[..],i*16+8), (result-pos) as u64);
            if n > 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(base,data[pos],n); }
            pos += n as i64;
        }
    }
    return result;
}

struct Alarm {
    expires: i64 = 0,
    interval: i64 = 0,
    delivery_tid: i64 = 0,
    saved_mask: u64 = 0,
    resume: knix_darwin_rt::DarwinRegs = knix_darwin_rt::DarwinRegs {},
}

fn alarm_time(raw: const u8[:], pos: i64) -> i64 {
    let sec = read_le64(raw,pos) as! i64;
    let us = read_le64(raw,pos+8) as! i64;
    if sec < 0 || sec > 9000000000000000 || us < 0 || us >= 1000000 { return -1; }
    return sec*1000 + (us+999)/1000;
}

fn alarm_syscall(timer: Alarm&, setting: bool, value: u64, previous: u64) -> i64 {
    let now = knix_darwin_rt::monotonic_ms();
    var raw: u8[32] = [0;32];
    var delay: i64 = 0;
    var period: i64 = 0;
    if setting && value != 0 {
        if !guest_ptr_ok(value,32) { return EFAULT; }
        let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0],value,32);
        delay = alarm_time(raw[..],16);
        period = alarm_time(raw[..],0);
        if delay < 0 || period < 0 { return EINVAL; }
    }
    if previous != 0 {
        if !guest_ptr_ok(previous,32) { return EFAULT; }
        let left = max(0,timer.expires-now);
        knix_darwin_fs::put_le64(raw[..],0,(timer.interval/1000) as u64);
        knix_darwin_fs::put_le64(raw[..],8,(timer.interval%1000*1000) as u64);
        knix_darwin_fs::put_le64(raw[..],16,(left/1000) as u64);
        knix_darwin_fs::put_le64(raw[..],24,(left%1000*1000) as u64);
        let _ = knix_darwin_rt::knix_darwin_write_mem(previous,raw[0],32);
    }
    if setting {
        timer.expires = if delay == 0 { 0 } else { now+delay };
        timer.interval = period;
    }
    return 0;
}

// ITIMER_REAL belongs to the guest, independent of the host worker alarm.
// Install a guest handler at a syscall boundary. The single saved frame
// serializes deliveries until rt_sigreturn restores the interrupted mask.
fn enter_handler(st: GuestState&, regs: knix_darwin_rt::DarwinRegs&, sig: i64) {
    let slot = st.threads.current;
    st.alarm.delivery_tid = st.threads.group.entries[slot].id;
    st.alarm.resume = regs;
    st.alarm.saved_mask = st.threads.slots[slot].blocked;
    st.threads.slots[slot].blocked |= st.actions.masks[sig] & ~0x40100;
    if (st.actions.flags[sig] & 0x40000000) == 0 {
        st.threads.slots[slot].blocked |= (1 as u64) << (sig-1);
    }
    regs.x[0] = sig as u64;
    // Only honor sa_restorer when SA_RESTORER (0x04000000) is set; glibc leaves it uninitialized.
    let use_restorer = (st.actions.flags[sig] & 0x04000000) != 0 && st.actions.restorers[sig] != 0;
    regs.x[30] = if use_restorer { st.actions.restorers[sig] } else { st.stub_va+16 };
    regs.pc = st.actions.handlers[sig];
}

fn alarm_delivery(st: GuestState&, regs: knix_darwin_rt::DarwinRegs&) {
    let timer: Alarm& = st.alarm;
    if timer.delivery_tid != 0 { return; }
    let sig = incoming(st);
    if sig != 0 {
        var clear: u8 = 0;
        let _ = knix_darwin_rt::knix_darwin_write_mem(st.inbox+(sig as u64),clear,1);
        let handler = st.actions.handlers[sig];
        // PostgreSQL installs a SIGURG handler to wake its self-pipe.
        // Without a handler, Linux ignores SIGURG.
        if handler == 1 || (handler == 0 && sig == 23) { return; }
        if handler == 0 {
            st.exited = true;
            st.exit_code = 128+sig;
            return;
        }
        if can_deliver_async(st, sig) { enter_handler(st,regs,sig); }
        return;
    }
    if child_ready(st) && can_deliver_async(st, 17) {
        st.child_pending = false;
        enter_handler(st,regs,17);
        return;
    }
    if timer.expires == 0 || (st.threads.slots[st.threads.current].blocked & 8192) != 0 { return; }
    let now = knix_darwin_rt::monotonic_ms();
    if timer.expires > now { return; }
    if timer.interval > 0 { timer.expires = now + timer.interval - (now-timer.expires)%timer.interval; }
    else { timer.expires = 0; }
    let handler = st.actions.handlers[14];
    if handler == 1 { return; }
    if handler == 0 || !can_deliver_async(st, 14) {
        st.exited = true;
        st.exit_code = 142;
        return;
    }
    enter_handler(st,regs,14);
}

// Only a private session leader can delegate its terminal to an owned job.
fn terminal_target(requested: i32, leader: i32, job: i32) -> bool
    requires leader > 0
    ensures owned: result == (requested > 0 && (requested == leader || requested == job))
{
    return requested == leader || (job > 0 && requested == job);
}

// The session leader alone records direct children accepted by setpgid.
// A pipeline stays addressable until its last member has been reaped.
fn owned_group(st: const GuestState&, group: i32) -> i32
    ensures identity: result == 0 || (result > 0 && result == group)
{
    if group <= 0 { return 0; }
    for entry in st.terminal_members {
        if entry.pid > 0 && entry.group == group { return group; }
    }
    return 0;
}

fn terminal_join(pid: i32, group: i32, known: i32) -> bool
    ensures admission: result == (pid > 0 && group > 0 && (pid == group || known == group))
{
    return pid > 0 && group > 0 && (group == pid || known == group);
}

fn terminal_group(st: const GuestState&, fd: i32, set: bool, address: u64) -> i64 {
    if !guest_ptr_ok(address,4) { return EFAULT; }
    var raw: u8[4] = [0;4];
    let leader = knix_darwin_rt::sys_getpid();
    if leader <= 0 || knix_darwin_rt::sys_getsid(0) != leader { return EPERM; }
    if !set {
        let group = knix_darwin_rt::sys_tcgetpgrp(fd);
        if group < 0 { return knix_darwin_rt::last_linux_errno(); }
        knix_darwin_fs::put_le32(raw[..],0,group as u64);
        let _ = knix_darwin_rt::knix_darwin_write_mem(address,raw[0],4);
        return 0;
    }
    let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0],address,4);
    let group = read_le32(raw[..],0) as! i32;
    if !terminal_target(group,leader,owned_group(st,group)) { return EPERM; }
    // Restore the original signal mask even when foreground transfer fails.
    var blocked_mask: u32 = 1 << 21;
    var old: u32 = 0;
    if knix_darwin_rt::sys_sigprocmask(1,blocked_mask,old) != 0 { return knix_darwin_rt::last_linux_errno(); }
    let rc = knix_darwin_rt::sys_tcsetpgrp(fd,group);
    let error = if rc < 0 { knix_darwin_rt::last_linux_errno() } else { 0 };
    if knix_darwin_rt::sys_sigprocmask(3,old,blocked_mask) != 0 { return knix_darwin_rt::last_linux_errno(); }
    return error;
}

// Preserve Linux errno and reject an unexpected positive status from the ABI.
fn terminal_status(code: i64) -> i64
    ensures status: result <= 0
    ensures preserve: code > 0 || result == code
    ensures invalid: code <= 0 || result == -5
{
    if code > 0 { return -5; }
    return code;
}

// Linux AArch64 TCGETS uses four u32 flags, line discipline and 19 chars.
// Darwin arm64 uses four u64 flags, 20 chars and two speeds. Preserve all
// host fields outside the subset needed for canonical/raw line handling.
fn terminal_modes(fd: i32, request: u64, address: u64) -> i64
    requires request >= 0x5401 && request <= 0x5404
{
    if !guest_ptr_ok(address,36) { return EFAULT; }
    if knix_darwin_rt::sys_getsid(0) != knix_darwin_rt::sys_getpid() { return EPERM; }
    var native: u8[72] = [0;72];
    var raw: u8[36] = [0;36];
    if knix_darwin_rt::sys_tcgetattr(fd,native[0]) != 0 { return knix_darwin_rt::last_linux_errno(); }
    let setting = request != 0x5401;
    if setting { let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0],address,36); }
    // Each pair is a Linux flag and its Darwin equivalent.
    let indexes = [0,0,0,0,0,0,0,0,0,1,1,3,3,3,3,3];
    let linux_bits: u64[16] = [1,2,4,8,32,64,128,256,1024,1,4,1,2,8,64,32768];
    let host_bits: u64[16] = [1,2,4,8,32,64,128,256,512,1,2,128,256,8,16,1024];
    for i in indexes.len {
        let off = indexes[i];
        let flags = read_le64(native[..],8*off);
        let guest = read_le32(raw[..],4*off) as u64;
        if setting {
            let value = if (guest & linux_bits[i]) != 0 { flags | host_bits[i] } else { flags & ~host_bits[i] };
            knix_darwin_fs::put_le64(native[..],8*off,value);
        } else if (flags & host_bits[i]) != 0 {
            knix_darwin_fs::put_le32(raw[..],4*off,guest | linux_bits[i]);
        }
    }
    let chars = [8,9,3,5,0,17,16,19,12,13,10,1,6,15,4,14,2];
    for i in chars.len {
        if i == 7 { continue; }
        let idx = 32+chars[i];
        if setting { native[idx] = raw[17+i]; } else { raw[17+i] = native[idx]; }
    }
    if setting {
        if knix_darwin_rt::sys_tcsetattr(fd,(request-0x5402) as i32,native[0]) != 0 {
            return knix_darwin_rt::last_linux_errno();
        }
    } else {
        let _ = knix_darwin_rt::knix_darwin_write_mem(address,raw[0],36);
    }
    return 0;
}

fn dispatch_syscall(st: GuestState&, fs: knix_darwin_fs::DarwinFs&, files: const knix_resources::VirtualFiles&, regs: knix_darwin_rt::DarwinRegs&) -> i64 {
    if st.deadline_ms > 0 {
        let now = knix_darwin_rt::monotonic_ms();
        if now >= st.deadline_ms {
            st.exited = true;
            st.exit_code = 124;
            return 0;
        }
    }
    let nr = regs.x[8];
    let a0 = regs.x[0];
    let a1 = regs.x[1];
    let a2 = regs.x[2];
    let a3 = regs.x[3];
    let a4 = regs.x[4];
    let a5 = regs.x[5];
    let head = st.threads.slots[st.threads.current].filter_head;
    if head != 0 {
        let verdict = knix_filter::decide(st.filters,head,nr as! u32,regs.x[..6]);
        if (verdict&0xffff0000) == knix_filter::ERRNO { return -(min(4095,verdict&65535) as i64); }
        if (verdict&0xffff0000) != knix_filter::ALLOW {
            if (verdict&0xffff0000)==knix_filter::TRAP && deliver_syscall_trap(st,regs,verdict) { return 31; }
            // Kill actions and unsupported deliveries stop before dispatch.
            st.exited = true;
            st.exit_code = 159;
            return EPERM;
        }
    }
    if nr == 139 {
        let slot = st.threads.current;
        let frame: knix_darwin_threads::TrapFrame& = st.threads.traps[slot];
        if frame.address != 0 {
            if regs.sp != frame.address || regs.pc != st.stub_va+24 { return EPERM; }
            // Import only the return value. The saved control flow, privilege
            // state and registers belong to the runtime and cannot be replaced.
            var result: u8[8] = [0;8];
            let _ = knix_darwin_rt::knix_darwin_read_mem(result[0],frame.address+312,8);
            frame.address = 0;
            let c: const knix_darwin_threads::Context& = frame.saved;
            regs.x = c.x; regs.q = c.q; regs.pc = c.pc; regs.sp = c.sp;
            regs.tpidr = c.tls; regs.nzcv = c.flags; regs.wide[3] = c.x18;
            st.threads.slots[slot].blocked = c.blocked;
            return read_le64(result[..],0) as! i64;
        }
        if st.alarm.delivery_tid != 0 && st.alarm.delivery_tid == st.threads.group.entries[slot].id {
            st.threads.slots[slot].blocked = st.alarm.saved_mask;
            let saved: const knix_darwin_rt::DarwinRegs& = st.alarm.resume;
            regs.x = saved.x; regs.q = saved.q; regs.pc = saved.pc; regs.sp = saved.sp;
            regs.tpidr = saved.tpidr; regs.nzcv = saved.nzcv; regs.wide[3] = saved.wide[3];
            st.alarm.delivery_tid = 0;
            return regs.x[0] as! i64;
        }
        return EPERM;
    }
    if nr >= 194 && nr <= 197 { return segment_call(st,nr,a0,a1,a2); }
    if nr == 215 || nr == 226 || (nr == 222 && (a3 & 0x10) != 0) {
        if a1 > 0xffffffffffffffff - a0 { return EINVAL; }
        for i in st.sysv_segments.len {
            let s: const Segment& = st.sysv_segments[i];
            if s.id != 0 && a0 < s.base + align_up(s.size,PAGE_SIZE) && a0+a1 > s.base { return EACCES; }
        }
    }
    if nr == 51 {
        // Only the non-traversable proc fdinfo root is supported.
        if fs.empty_root || (st.threads.slots[st.threads.current].rights.effective & knix_user_ns::CHANGE_ROOT) == 0 { return EPERM; }
        var path: u8[>..] = [];
        if !knix_darwin_fs::read_guest_cstr(a0,path) { return EFAULT; }
        if path[..] != "/proc/self/fdinfo/" && path[..] != "/proc/self/fdinfo" { return ENOENT; }
        if st.share_fs {
            var token: u8 = 1;
            if knix_darwin_rt::sys_write(st.vfork_notify,token,1) != 1 { return EIO; }
        }
        seal_root(fs);
        return 0;
    }
    if fs.empty_root {
        if (nr >= 34 && nr <= 38) || nr == 43 || nr == 48 || nr == 50 || nr == 53 ||
           nr == 54 || nr == 78 || nr == 88 || nr == 200 || nr == 203 || nr == 221 ||
           nr == 276 || nr == 439 || (nr == 206 && a4 != 0) { return ENOENT; }
    }
    knix_darwin_fs::reap_rights(fs,false);
    if nr == 26 { return knix_notify::create(fs,a0); }
    if nr == 27 { return knix_notify::watch(fs,fd_arg(a0),a1,a2 as! u32); }
    if nr == 28 { return knix_notify::remove(fs,fd_arg(a0),a1 as! u32); }
    if nr == 19 { return knix_darwin_events::create(fs,true,a0,a1); }
    if nr == 20 { return knix_darwin_events::create(fs,false,0,a0); }
    if nr == 21 {
        if a1 != 2 && !guest_ptr_ok(a3,16) { return EFAULT; }
        return knix_darwin_events::control(fs,fd_arg(a0),a1,fd_arg(a2),a3);
    }
    if nr == 22 {
        if a4 != 0 { return -95; }
        if !guest_ptr_ok(a1,min(a2,512)*16) { return EFAULT; }
        let max_slice, sig_hit = signal_wait_slice(st);
        if sig_hit {
            st.threads.slots[st.threads.current].polling = false;
            return EINTR;
        }
        return knix_darwin_events::wait_events(fs,st.threads,fd_arg(a0),a1,a2 as! i32,a3 as! i32,max_slice);
    }
    if nr == 277 {
        if a0 != 1 { return EINVAL; }
        return install_filter(st,a1,a2);
    }
    // Yield the virtual CPU on blocking reads. A writer may be another
    // guest thread in the same host process.
    if ((nr == 63 || nr == 65 || nr == 207) && a2 != 0) || (nr == 212 && (a2&64)==0) {
        let fd = fd_arg(a0);
        let ctx: knix_darwin_threads::Context& = st.threads.slots[st.threads.current];
        let resumed = ctx.polling;
        ctx.polling = false;
        if fd >= 0 && fd < fs.fds.len && (st.threads.group.active > 1 || resumed) {
            let entry: const knix_darwin_fs::FdEntry& = fs.fds[fd];
            if (entry.flags&0x800)==0 && (nr != 207 || (a3&64)==0) &&
               (entry.kind == .Pipe || entry.kind == .Socket || entry.kind == .Notify || entry.kind == .Counter) {
                var pollfd = knix_darwin_rt::DarwinPollFd {fd:entry.host_fd,events:1};
                let ms = knix_darwin_events::slice_ms(st.threads,-1);
                if (entry.kind != .Counter || fs.fds[entry.event_root].counter.count == 0) &&
                   knix_darwin_rt::sys_poll(pollfd,1,ms) == 0 {
                    ctx.polling = true;
                    return 0;
                }
            }
        }
    }
    if nr == 63 {
        let n = min(a2, 1048576) as i64;
        if n == 0 { return 0; }
        if !guest_ptr_ok(a1, n as u64) { return EFAULT; }
        var buf: u8[>..] = [];
        buf.resize(n, 0);
        let got = do_read_bytes(fs, files, fd_arg(a0), buf[..]);
        if got > 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(a1, buf[0], got as u64); }
        return got;
    }
    if nr == 64 {
        let n = min(a2, 1048576) as i64;
        if n == 0 { return 0; }
        if !guest_ptr_ok(a1, n as u64) { return EFAULT; }
        var buf: u8[>..] = [];
        buf.resize(n, 0);
        let _ = knix_darwin_rt::knix_darwin_read_mem(buf[0], a1, n as u64);
        return do_write_bytes(st, fs, fd_arg(a0), buf[..]);
    }
    if nr == 69 || nr == 70 {
        return positioned_vector(fs,fd_arg(a0),a1,a2,(a3 | (a4 << 32)) as! i64,nr == 70);
    }
    if nr == 65 || nr == 66 {
        let fd = fd_arg(a0);
        let iovcnt = a2 as i64;
        if iovcnt < 0 || iovcnt > 1024 { return EINVAL; }
        if iovcnt > 0 && !guest_ptr_ok(a1, (iovcnt as u64) * 16) { return EFAULT; }
        var total: i64 = 0;
        var iov_raw: u8[16] = [0; 16];
        var buf: u8[>..] = [];
        for i in iovcnt {
            let _ = knix_darwin_rt::knix_darwin_read_mem(iov_raw[0], a1 + (i as u64) * 16, 16);
            let base = read_le64(iov_raw[..], 0);
            let len = read_le64(iov_raw[..], 8);
            if len == 0 { continue; }
            if len > 0x7ffff000 { return EINVAL; }
            let take = min(len, 1048576) as i64;
            if !guest_ptr_ok(base, take as u64) { return if total > 0 { total } else { EFAULT }; }
            buf.resize(take, 0);
            if nr == 66 {
                let _ = knix_darwin_rt::knix_darwin_read_mem(buf[0], base, take as u64);
                let w = do_write_bytes(st, fs, fd, buf[..]);
                if w < 0 { return if total > 0 { total } else { w }; }
                total += w;
                if w < take { break; }
            } else {
                let r = do_read_bytes(fs, files, fd, buf[..]);
                if r < 0 { return if total > 0 { total } else { r }; }
                if r > 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(base, buf[0], r as u64); }
                total += r;
                if r < take { break; }
            }
        }
        return total;
    }
    if nr == 67 || nr == 68 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
        let e: const knix_darwin_fs::FdEntry& = fs.fds[fd];
        let n = min(a2, 1048576) as i64;
        let off = a3 as! i64;
        if off < 0 { return EINVAL; }
        if n == 0 { return 0; }
        var buf: u8[>..] = [];
        buf.resize(n, 0);
        if nr == 67 {
            if e.kind == .SnapshotFile {
                let snap = knix_resources::file_bytes(files, knix_resources::FileId { e.snap_id }, off as u64, n);
                if snap.len > 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(a1, snap[0], snap.len as u64); }
                return snap.len;
            }
            if e.kind != .HostFile { return ESPIPE; }
            let r = knix_darwin_rt::sys_pread(e.host_fd, buf[0], n as u64, off);
            if r > 0 { knix_notify::activity(fs,fd,1); }
            if r > 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(a1, buf[0], r as u64); }
            return if r < 0 { knix_darwin_rt::last_linux_errno() } else { r };
        }
        if e.kind != .HostFile || e.read_only { return EBADF; }
        let _ = knix_darwin_rt::knix_darwin_read_mem(buf[0], a1, n as u64);
        let w = knix_darwin_rt::sys_pwrite(e.host_fd, buf[0], n as u64, off);
        if w > 0 { knix_notify::activity(fs,fd,2); }
        return if w < 0 { knix_darwin_rt::last_linux_errno() } else { w };
    }
    if nr == 56 { return do_openat(st, fs, files, fd_arg(a0), a1, a2, a3); }
    if nr == 57 { return do_close(fs, fd_arg(a0)); }
    if nr == 62 {
        let fd = fd_arg(a0);
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
        let e: knix_darwin_fs::FdEntry& = fs.fds[fd];
        let off = a1 as! i64;
        let whence = (a2 & 0xffffffff) as! i32;
        if e.kind == .HostFile {
            let r = knix_darwin_rt::sys_lseek(e.host_fd, off, whence);
            return if r < 0 { knix_darwin_rt::last_linux_errno() } else { r };
        }
        if e.kind == .SnapshotFile || e.kind == .VirtualText || e.kind == .StdInSnapshot || e.kind == .Memfd {
            let sz: i64 = if e.kind == .SnapshotFile { knix_resources::file_size(files, knix_resources::FileId { e.snap_id }) }
                          else if e.kind == .VirtualText && knix_darwin_fs::fstr_view(e.guest_path) == "/etc/hosts" { fs.net.domains.len }
                          else if e.kind == .VirtualText { e.vtext.len }
                          else if e.kind == .Memfd {
                              if e.memfd_id >= 0 && (e.memfd_id as i64) < knix_darwin_fs::MAX_MEMFDS && fs.memfd_slots[e.memfd_id].active { fs.memfd_slots[e.memfd_id].len } else { 0 }
                          }
                          else { fs.stdin_bytes.len };
            var npos: i64 = 0;
            if whence == 0 { npos = off; }
            else if whence == 1 { npos = (e.offset as i64) + off; }
            else if whence == 2 { npos = sz + off; }
            else { return EINVAL; }
            if npos < 0 { return EINVAL; }
            e.offset = npos as u64;
            return npos;
        }
        return ESPIPE;
    }
    if nr == 80 { return do_stat_common(st, fs, files, fd_arg(a0), 0, a1, 0x1000, false); }
    if nr == 79 { return do_stat_common(st, fs, files, fd_arg(a0), a1, a2, a3, false); }
    if nr == 291 { return do_stat_common(st, fs, files, fd_arg(a0), a1, a4, a2, true); }
    if nr == 61 { return do_getdents64(st,fs, files, fd_arg(a0), a1, a2); }
    if nr == 17 {
        let cur = knix_darwin_fs::fstr_view(fs.cwd);
        let need = cur.len + 1;
        if (a1 as i64) < need { return ERANGE; }
        var tmp: u8[>..] = [];
        knix_darwin_fs::cstr(cur, tmp);
        let _ = knix_darwin_rt::knix_darwin_write_mem(a0, tmp[0], need as u64);
        return need;
    }
    if nr == 49 {
        var raw: u8[>..] = [];
        if !knix_darwin_fs::read_guest_cstr(a0, raw) { return EFAULT; }
        var norm: u8[>..] = [];
        if !knix_darwin_fs::normalize_guest_path(knix_darwin_fs::fstr_view(fs.cwd), raw[..], norm) { return ENOENT; }
        if fs.empty_root && norm[..] != "/" { return ENOENT; }
        if st.share_fs && !fs.empty_root { return EPERM; }
        knix_darwin_fs::fstr_set(fs.cwd, norm[..]);
        return 0;
    }
    if nr == 50 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].guest_path.len == 0 { return EBADF; }
        fs.cwd = fs.fds[fd].guest_path;
        return 0;
    }
    if nr == 34 || nr == 35 || nr == 48 || nr == 439 || nr == 53 || nr == 78 {
        var raw: u8[>..] = [];
        if !knix_darwin_fs::read_guest_cstr(a1, raw) { return EFAULT; }
        var base: u8[>..] = [];
        if !resolve_at_base(fs, fd_arg(a0), base) { return EBADF; }
        var norm: u8[>..] = [];
        if !knix_darwin_fs::normalize_guest_path(base[..], raw[..], norm) { return ENOENT; }
        if (nr == 48 || nr == 439) && (norm[..]=="/dev" || norm[..]=="/dev/video0") && knix_video::enabled(fs) {
            return if norm[..]=="/dev/video0" && (a2&1)!=0 { EACCES } else { 0 };
        }
        if (nr == 48 || nr == 439) && fs.net.mode == .Online &&
           norm[..] == (if fs.net.domains.count > 0 { "/etc/hosts" } else { "/etc/resolv.conf" }) {
            if (a2&~7) != 0 { return EINVAL; }
            return if (a2&3) != 0 { EACCES } else { 0 };
        }
        if (nr == 48 || nr == 439) && knix_user_ns::file(norm[..]) != .None {
            if (a2&~7) != 0 { return EINVAL; }
            if (a2&1) != 0 || ((a2&2) != 0 && fs.scope.owner != knix_darwin_rt::sys_getpid()) { return EACCES; }
            return 0;
        }
        if nr == 78 && (norm[..] == "/proc/self/ns/user" || norm[..] == "/proc/self/ns/pid") {
            let target = if norm[..] == "/proc/self/ns/user" { str("user:[",knix_user_ns::inode(fs.scope),"]") }
                         else { str("pid:[",knix_pid_ns::inode(st.pids),"]") };
            let take = min(target.len as u64,a3);
            if take == 0 { return EINVAL; }
            if !guest_ptr_ok(a2,take) { return EFAULT; }
            let _ = knix_darwin_rt::knix_darwin_write_mem(a2,target[0],take);
            return take as i64;
        }
        let is_proc_dir = proc_dir(norm[..]) || proc_task_id(st,norm[..]) != 0;
        if (nr == 48 || nr == 439) && (is_proc_dir || norm[..] == "/proc/self/ns/user" || norm[..] == "/proc/self/ns/pid") {
            if (a2&~7)!=0 { return EINVAL; }
            if (a2&2)!=0 || ((a2&1)!=0 && !is_proc_dir) { return EACCES; }
            return 0;
        }
        if nr == 78 && norm[..] == "/proc/self" {
            let target = str(guest_pid(st));
            let take = min(target.len as u64,a3);
            if take == 0 { return EINVAL; }
            if !guest_ptr_ok(a2,take) { return EFAULT; }
            let _ = knix_darwin_rt::knix_darwin_write_mem(a2,target[0],take);
            return take as i64;
        }
        if nr == 78 && norm.len > 14 && norm[..14] == "/proc/self/fd/" {
            let fd = proc_descriptor(fs,base[..],raw[..],norm[14..]);
            var target: u8[>..] = [];
            if fd < 0 || !knix_darwin_fs::descriptor_link(fs,fd,target) { return ENOENT; }
            let take = min(target.len as u64,a3);
            if take == 0 { return EINVAL; }
            if !guest_ptr_ok(a2,take) { return EFAULT; }
            let _ = knix_darwin_rt::knix_darwin_write_mem(a2,target[0],take);
            return take as i64;
        }
        if nr == 78 && norm[..] == "/proc/self/exe" {
            let ex = knix_darwin_fs::fstr_view(fs.exe_path);
            let take = min(ex.len as u64, a3);
            if take > 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(a2, ex[0], take); }
            return take as i64;
        }
        var rel: u8[>..] = [];
        if nr == 34 && norm[..] == "/" { return EEXIST; }
        let midx = if nr == 48 || nr == 439 { knix_darwin_fs::follow_mount(fs,norm[..],rel) }
                   else { knix_darwin_fs::resolve_mount(fs,norm[..],rel) };
        if midx < 0 && knix_darwin_fs::is_virtual_ancestor(fs,norm[..]) {
            if nr == 78 { return EINVAL; }
            if nr == 34 { return EEXIST; }
            if nr == 48 || nr == 439 { return if (a2&2)!=0 { EROFS } else { 0 }; }
            return EROFS;
        }
        if midx < 0 { return ENOENT; }
        var rel_c: u8[>..] = [];
        knix_darwin_fs::cstr(rel[..], rel_c);
        if nr == 48 || nr == 439 {
            var dst = knix_darwin_rt::DarwinStat {};
            if knix_darwin_rt::sys_fstatat(fs.mounts[midx].root_fd, rel_c[0], dst, 0) != 0 {
                return knix_darwin_rt::last_linux_errno();
            }
            if (a2 & 2) != 0 && fs.mounts[midx].read_only { return EROFS; }
            return 0;
        }
        if nr == 78 {
            let cap = min(a3, 4096) as i64;
            if cap <= 0 { return EINVAL; }
            var rbuf: u8[>..] = [];
            rbuf.resize(cap, 0);
            let n = knix_darwin_rt::sys_readlinkat(fs.mounts[midx].root_fd, rel_c[0], rbuf[0], cap as u64);
            if n < 0 { return knix_darwin_rt::last_linux_errno(); }
            let _ = knix_darwin_rt::knix_darwin_write_mem(a2, rbuf[0], n as u64);
            return n;
        }
        if fs.mounts[midx].read_only { return EROFS; }
        if nr == 34 {
            let rc = knix_darwin_rt::sys_mkdirat(fs.mounts[midx].root_fd, rel_c[0], ((a2 as u32) & ~fs.umask) & 0x1ff);
            if rc == 0 { knix_notify::change(fs,norm[..],0x100,true); }
            return if rc == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
        }
        if nr == 35 {
            let df = if (a2 & 0x200) != 0 { knix_darwin_rt::AT_REMOVEDIR } else { 0 };
            let rc = knix_darwin_rt::sys_unlinkat(fs.mounts[midx].root_fd, rel_c[0], df);
            if rc == 0 {
                knix_notify::change(fs,norm[..],0x200,df!=0);
                knix_notify::retarget_files(fs,norm[..],"",false);
            }
            return if rc == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
        }
        if nr == 53 {
            let rc = knix_darwin_rt::sys_fchmodat(fs.mounts[midx].root_fd, rel_c[0], (a2 as u32) & 0xfff, 0);
            if rc == 0 { knix_notify::change(fs,norm[..],4); }
            return if rc == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
        }
    }
    if nr == 38 || nr == 276 {
        var r1: u8[>..] = []; var r2: u8[>..] = [];
        if !knix_darwin_fs::read_guest_cstr(a1, r1) || !knix_darwin_fs::read_guest_cstr(a3, r2) { return EFAULT; }
        var b1: u8[>..] = []; var b2: u8[>..] = [];
        if !resolve_at_base(fs, fd_arg(a0), b1) ||
           !resolve_at_base(fs, fd_arg(a2), b2) { return EBADF; }
        var n1: u8[>..] = []; var n2: u8[>..] = [];
        if !knix_darwin_fs::normalize_guest_path(b1[..], r1[..], n1) ||
           !knix_darwin_fs::normalize_guest_path(b2[..], r2[..], n2) { return ENOENT; }
        var rel1: u8[>..] = []; var rel2: u8[>..] = [];
        let m1 = knix_darwin_fs::resolve_mount(fs, n1[..], rel1);
        let m2 = knix_darwin_fs::resolve_mount(fs, n2[..], rel2);
        if m1 < 0 || m2 < 0 { return ENOENT; }
        if fs.mounts[m1].read_only || fs.mounts[m2].read_only { return EROFS; }
        var c1: u8[>..] = []; var c2: u8[>..] = [];
        knix_darwin_fs::cstr(rel1[..], c1); knix_darwin_fs::cstr(rel2[..], c2);
        let rc = knix_darwin_rt::sys_renameat(fs.mounts[m1].root_fd, c1[0], fs.mounts[m2].root_fd, c2[0]);
        if rc == 0 && n1[..] != n2[..] {
            var meta = knix_darwin_rt::DarwinStat {};
            let directory = knix_darwin_rt::sys_fstatat(fs.mounts[m2].root_fd,c2[0],meta,knix_darwin_rt::AT_SYMLINK_NOFOLLOW)==0 &&
                            (meta.mode&0xf000)==0x4000;
            knix_notify::moved(fs,n1[..],n2[..],directory);
        }
        return if rc == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
    }
    if nr == 36 {
        var target: u8[>..] = []; var link_raw: u8[>..] = [];
        if !knix_darwin_fs::read_guest_cstr(a0, target) || !knix_darwin_fs::read_guest_cstr(a2, link_raw) { return EFAULT; }
        var base: u8[>..] = [];
        if !resolve_at_base(fs, fd_arg(a1), base) { return EBADF; }
        var norm: u8[>..] = [];
        if !knix_darwin_fs::normalize_guest_path(base[..], link_raw[..], norm) { return ENOENT; }
        var rel: u8[>..] = [];
        let midx = knix_darwin_fs::resolve_mount(fs, norm[..], rel);
        if midx < 0 { return ENOENT; }
        if fs.mounts[midx].read_only { return EROFS; }
        var tc: u8[>..] = []; var rc: u8[>..] = [];
        knix_darwin_fs::cstr(target[..], tc); knix_darwin_fs::cstr(rel[..], rc);
        let r = knix_darwin_rt::sys_symlinkat(tc[0], fs.mounts[midx].root_fd, rc[0]);
        return if r == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
    }
    if nr == 37 {
        var r1: u8[>..] = []; var r2: u8[>..] = [];
        if !knix_darwin_fs::read_guest_cstr(a1, r1) || !knix_darwin_fs::read_guest_cstr(a3, r2) { return EFAULT; }
        var b1: u8[>..] = []; var b2: u8[>..] = [];
        if !resolve_at_base(fs, fd_arg(a0), b1) || !resolve_at_base(fs, fd_arg(a2), b2) { return EBADF; }
        var n1: u8[>..] = []; var n2: u8[>..] = [];
        if !knix_darwin_fs::normalize_guest_path(b1[..], r1[..], n1) ||
           !knix_darwin_fs::normalize_guest_path(b2[..], r2[..], n2) { return ENOENT; }
        var rel1: u8[>..] = []; var rel2: u8[>..] = [];
        let m1 = knix_darwin_fs::resolve_mount(fs, n1[..], rel1);
        let m2 = knix_darwin_fs::resolve_mount(fs, n2[..], rel2);
        if m1 < 0 || m2 < 0 { return ENOENT; }
        if fs.mounts[m1].read_only || fs.mounts[m2].read_only { return EROFS; }
        var c1: u8[>..] = []; var c2: u8[>..] = [];
        knix_darwin_fs::cstr(rel1[..], c1); knix_darwin_fs::cstr(rel2[..], c2);
        let r = knix_darwin_rt::sys_linkat(fs.mounts[m1].root_fd, c1[0], fs.mounts[m2].root_fd, c2[0], 0);
        return if r == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
    }
    if nr == 43 || nr == 44 {
        var sf: u8[120] = [0; 120];
        var proc = false;
        if nr == 44 {
            let fd = fd_arg(a0);
            if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind == .Free { return EBADF; }
            let path = knix_darwin_fs::fstr_view(fs.fds[fd].guest_path);
            proc = fs.fds[fd].host_fd < 0 && (proc_dir(path) || fs.fds[fd].namespace_owner != 0);
        } else {
            var path: u8[>..] = [];
            if !knix_darwin_fs::read_guest_cstr(a0,path) { return EFAULT; }
            proc = proc_dir(path[..]) || knix_user_ns::file(path[..]) != .None;
        }
        knix_darwin_fs::put_le64(sf[..], 0, if proc { 0x9fa0 } else { 0x01021994 });
        knix_darwin_fs::put_le64(sf[..], 8, 4096);
        knix_darwin_fs::put_le64(sf[..], 16, 1048576);
        knix_darwin_fs::put_le64(sf[..], 24, 524288);
        knix_darwin_fs::put_le64(sf[..], 32, 524288);
        knix_darwin_fs::put_le64(sf[..], 40, 1048576);
        knix_darwin_fs::put_le64(sf[..], 48, 524288);
        knix_darwin_fs::put_le64(sf[..], 64, 255);
        knix_darwin_fs::put_le64(sf[..], 72, 4096);
        let _ = knix_darwin_rt::knix_darwin_write_mem(a1, sf[0], 120);
        return 0;
    }
    if nr == 52 {
        let fd = fd_arg(a0);
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind != .HostFile || fs.fds[fd].read_only { return EBADF; }
        let r = knix_darwin_rt::sys_fchmod(fs.fds[fd].host_fd, (a1 as u32) & 0xfff);
        return if r == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
    }
    if nr == 54 || nr == 55 || nr == 88 { return 0; }
    if nr == 72 { return select_sets(st,fs,fd_arg(a0),a1,a2,a3,a4,a5); }
    if nr == 73 { return poll_list(st,fs,a0,a1,a2,a3,a4); }
    // Linux arm64 truncate(path, length). PostgreSQL truncates dropped
    // relations by name before unlinking them at the next checkpoint.
    if nr == 45 {
        let length = a1 as! i64;
        if length < 0 { return EINVAL; }
        // Resolve through the guest mount like openat. Never create a
        // missing relation or truncate before checking the file type.
        let fd = do_openat(st, fs, files, -100, a0, 0x801, 0); // O_WRONLY | O_NONBLOCK
        if fd < 0 { return fd; }
        defer { let _ = do_close(fs, fd); }
        let entry = fs.fds[fd];
        if entry.kind == .HostDir { return EISDIR; }
        if entry.kind != .HostFile { return EINVAL; }
        var dst = knix_darwin_rt::DarwinStat {};
        if knix_darwin_rt::sys_fstat(entry.host_fd, dst) != 0 { return knix_darwin_rt::last_linux_errno(); }
        if (dst.mode & 0xf000) != 0x8000 { return EINVAL; }
        if knix_darwin_rt::sys_ftruncate(entry.host_fd, length) != 0 { return knix_darwin_rt::last_linux_errno(); }
        return 0;
    }
    if nr == 46 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
        if fs.fds[fd].kind == .Memfd {
            let nlen = a1 as! i64;
            let mid = fs.fds[fd].memfd_id;
            if nlen < 0 || nlen > knix_darwin_fs::MAX_MEMFD_BYTES { return EINVAL; }
            let host = fs.fds[fd].host_fd;
            if mid < 0 || mid >= knix_darwin_fs::MAX_MEMFDS || !fs.memfd_slots[mid].active { return EBADF; }
            let previous = fs.memfd_slots[mid].len;
            if !knix_darwin_fs::memfd_resize(fs, mid, nlen) { return ENOMEM; }
            if host >= 0 && knix_darwin_rt::sys_ftruncate(host,nlen) != 0 {
                fs.memfd_slots[mid].len = previous;
                return knix_darwin_rt::last_linux_errno();
            }
            return 0;
        }
        if fs.fds[fd].kind != .HostFile || fs.fds[fd].read_only { return EBADF; }
        if knix_darwin_rt::sys_ftruncate(fs.fds[fd].host_fd, a1 as! i64) != 0 { return knix_darwin_rt::last_linux_errno(); }
        knix_notify::activity(fs,fd,2);
        return 0;
    }
    // A synchronous flush is stronger than a sync_file_range write hint.
    if nr == 82 || nr == 83 || nr == 84 {
        if nr == 84 && (a3 & ~7) != 0 { return EINVAL; }
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
        if fs.fds[fd].kind == .HostFile && knix_darwin_rt::sys_fsync(fs.fds[fd].host_fd) != 0 {
            return knix_darwin_rt::last_linux_errno();
        }
        return 0;
    }
    if nr == 81 { return 0; }
    if nr == 32 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].host_fd < 0 { return EBADF; }
        return if knix_darwin_rt::sys_flock(fs.fds[fd].host_fd, (a1 & 0xffffffff) as! i32) == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
    }
    if nr == 23 || nr == 24 {
        let oldfd = (a0 & 0xffffffff) as! i32 as i64;
        if oldfd < 0 || oldfd >= knix_darwin_fs::MAX_FDS || fs.fds[oldfd].kind == .Free { return EBADF; }
        let newfd = if nr == 23 { knix_darwin_fs::alloc_fd(fs) } else { (a1 & 0xffffffff) as! i32 as i64 };
        if newfd < 0 || newfd >= knix_darwin_fs::MAX_FDS { return if nr == 23 { EMFILE } else { EBADF }; }
        if nr == 24 && oldfd == newfd { return EINVAL; }
        if fs.fds[newfd].kind != .Free { let _ = do_close(fs, newfd); }
        return duplicate_fd(fs, oldfd, newfd, nr == 24 && (a2 & 0x80000) != 0);
    }
    if nr == 59 {
        if (a1&~0x80800)!=0 { return EINVAL; }
        if !guest_ptr_ok(a0,8) { return EFAULT; }
        var pfds: i32[2] = [-1, -1];
        if knix_darwin_rt::sys_pipe(pfds) != 0 { return knix_darwin_rt::last_linux_errno(); }
        if (a1 & 0x800) != 0 {
            for i in 2 {
                let status = pipe_status(pfds[i], true, a1);
                if status < 0 {
                    let _ = knix_darwin_rt::sys_close(pfds[0]);
                    let _ = knix_darwin_rt::sys_close(pfds[1]);
                    return status;
                }
            }
        }
        let rfd = knix_darwin_fs::alloc_fd(fs);
        if rfd < 0 { let _ = knix_darwin_rt::sys_close(pfds[0]); let _ = knix_darwin_rt::sys_close(pfds[1]); return EMFILE; }
        let cloexec = (a1 & 0x80000) != 0;
        fs.fds[rfd] = knix_darwin_fs::FdEntry { kind: .Pipe, host_fd: pfds[0], flags:a1&0x800, cloexec: cloexec };
        let wfd = knix_darwin_fs::alloc_fd(fs);
        if wfd < 0 { let _ = do_close(fs, rfd); let _ = knix_darwin_rt::sys_close(pfds[1]); return EMFILE; }
        fs.fds[wfd] = knix_darwin_fs::FdEntry { kind: .Pipe, host_fd: pfds[1], flags:1|(a1&0x800), cloexec: cloexec };
        var out: u8[8] = [0; 8];
        knix_darwin_fs::put_le32(out[..], 0, rfd as u64);
        knix_darwin_fs::put_le32(out[..], 4, wfd as u64);
        let _ = knix_darwin_rt::knix_darwin_write_mem(a0, out[0], 8);
        return 0;
    }
    if nr == 25 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind == .Free { return EBADF; }
        let cmd = a1;
        if cmd == 1 { return if fs.fds[fd].cloexec { 1 } else { 0 }; }
        if cmd == 2 { fs.fds[fd].cloexec = (a2 & 1) != 0; return 0; }
        if cmd == 3 {
            if fs.fds[fd].kind == .Pipe || fs.fds[fd].kind == .Socket {
                return pipe_status(fs.fds[fd].host_fd, false, 0);
            }
            return fs.fds[fd].flags as i64;
        }
        if cmd == 4 {
            let e: knix_darwin_fs::FdEntry& = fs.fds[fd];
            if e.kind == .Socket || e.kind == .Pipe {
                let rc = pipe_status(e.host_fd, true, a2);
                if rc < 0 { return rc; }
            }
            e.flags = (e.flags&3) | (a2&~3);
            if e.event_root >= 0 {
                for i in fs.fds.len {
                    if fs.fds[i].event_root == e.event_root { fs.fds[i].flags = e.flags; }
                }
            }
            return 0;
        }
        if cmd >= 5 && cmd <= 7 {
            if fs.fds[fd].kind != .HostFile { return EBADF; }
            return file_record_lock(fs.fds[fd].host_fd, cmd, a2);
        }
        if cmd == 0 || cmd == 1030 {
            let nfd = knix_darwin_fs::alloc_fd(fs, a2 as i64);
            if nfd < 0 { return EMFILE; }
            return duplicate_fd(fs, fd, nfd, cmd == 1030);
        }
        return 0;
    }
    if nr == 29 {
        let fd = fd_arg(a0);
        if fd < 0 || fd >= fs.fds.len || fs.fds[fd].kind == .Free { return EBADF; }
        let e: const knix_darwin_fs::FdEntry& = fs.fds[fd];
        if e.kind == .Video {
            return knix_video::control(fs,st.shared,fd,a1 as! u32,a2);
        }
        if e.kind == .StdInHost || e.kind == .StdOut || e.kind == .StdErr {
            if a1 >= 0x5401 && a1 <= 0x5404 { return terminal_status(terminal_modes(e.host_fd,a1,a2)); }
            if a1 == 0x540f || a1 == 0x5410 {
                if st.pids.init != 0 || fs.scope.owner != 0 { return EPERM; }
                return terminal_status(terminal_group(st,e.host_fd,a1 == 0x5410,a2));
            }
        }
        // Linux and Darwin winsize both contain four native-endian u16s.
        // Only query inherited terminal descriptors, never an arbitrary host ioctl.
        if a1 == 0x5413 && (e.kind == .StdInHost || e.kind == .StdOut || e.kind == .StdErr) {
            if !guest_ptr_ok(a2,8) { return EFAULT; }
            if knix_darwin_rt::knix_darwin_ioctl_arg(e.host_fd,0x40087468,a2) < 0 {
                return knix_darwin_rt::last_linux_errno();
            }
            return 0;
        }
        // if_indextoname and if_nametoindex must resolve the same
        // guest interfaces advertised by the route socket.
        if e.kind == .Socket && (a1 == 0x8910 || a1 == 0x8933) {
            if !guest_ptr_ok(a2,40) { return EFAULT; }
            return knix_netlink::interface_name(fs,a2,a1 == 0x8910);
        }
        // Linux FIONREAD on byte streams. Darwin encodes direction and
        // sizeof(int) in the ioctl number. Packet transports have framing.
        if (a1 & 0xffffffff) == 0x541b && (e.kind == .Notify || e.kind == .Pipe || (e.kind == .Socket && e.sock_type == 1)) {
            if !guest_ptr_ok(a2,4) { return EFAULT; }
            if knix_darwin_rt::knix_darwin_ioctl_arg(e.host_fd,0x4004667f,a2) < 0 {
                return knix_darwin_rt::last_linux_errno();
            }
            return 0;
        }
        return ENOTTY;
    }
    if nr == 166 { let prev = fs.umask; fs.umask = (a0 as u32) & 0x1ff; return prev as i64; }

    if nr == 214 {
        if a0 == 0 || a0 < st.brk_base || a0 > st.brk_limit { return st.brk_cur as i64; }
        let old_end = align_up(st.brk_cur, PAGE_SIZE);
        let new_end = align_up(a0, PAGE_SIZE);
        if new_end != old_end {
            let start = min(old_end,new_end);
            let i = knix_execution::first_mapping(st.mappings,start);
            if i >= st.mappings.ranges.len || st.mappings.ranges[i].start > start ||
               st.mappings.ranges[i].limit < max(old_end,new_end) { return st.brk_cur as i64; }
        }
        if new_end < old_end {
            let mp = knix_darwin_rt::sys_mmap(new_end,old_end-new_end,knix_darwin_rt::PROT_NONE,
                knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON | knix_darwin_rt::MAP_FIXED,-1,0);
            if mp != new_end { return st.brk_cur as i64; }
            knix_anon::change(st.anonymous,new_end,old_end);
        } else if new_end > old_end {
            let mp = knix_darwin_rt::sys_mmap(old_end, new_end - old_end,
                knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE,
                knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON | knix_darwin_rt::MAP_FIXED, -1, 0);
            if mp != old_end { return st.brk_cur as i64; }
            knix_execution::own_mapping(st.mappings,old_end,new_end);
            knix_anon::change(st.anonymous,old_end,new_end);
            knix_anon::append(st.anonymous,old_end,new_end,knix_darwin_rt::PROT_READ|knix_darwin_rt::PROT_WRITE);
        }
        st.brk_cur = a0;
        return st.brk_cur as i64;
    }
    if nr == 222 {
        if a1 == 0 || a1 > 0x1000000000000 { return EINVAL; }
        let len = align_up(a1, PAGE_SIZE);
        let prot = (a2 & 7) as i32;
        if (prot & knix_darwin_rt::PROT_WRITE) != 0 && (prot & knix_darwin_rt::PROT_EXEC) != 0 { return EACCES; }
        let is_fixed = (a3 & 0x10) != 0;
        let is_anon = (a3 & 0x20) != 0;
        if is_fixed {
            if a0 > 0xffffffffffffffff-len { return EINVAL; }
            // V8 releases a shared view by replacing it with an inaccessible
            // private reservation. No bytes of the old backing survive mmap.
            if !(is_anon && (a3&3)==2 && prot==0) &&
               !knix_execution::allows_shared_protection(st.shared,a0,a0+len,false,true) { return EINVAL; }
        }
        if (a3&3) == 1 {
            if (prot & knix_darwin_rt::PROT_EXEC) != 0 { return EACCES; }
            var flags = knix_darwin_rt::MAP_SHARED;
            var host: i32 = -1;
            var writable = true;
            var video_slot: u64 = 0;
            if is_fixed { flags |= knix_darwin_rt::MAP_FIXED; }
            if is_anon {
                flags |= knix_darwin_rt::MAP_ANON;
            } else {
                let fd = fd_arg(a4);
                if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind == .Free { return EBADF; }
                let file: const knix_darwin_fs::FdEntry& = fs.fds[fd];
                if file.kind == .Video {
                    if is_fixed || prot != knix_darwin_text::WRITE_PAGE { return EINVAL; }
                    video_slot = knix_video::slot_for_map(st.shared,file.capture,a5,len);
                    if video_slot == 0 { return EINVAL; }
                    flags |= knix_darwin_rt::MAP_ANON;
                } else {
                    if (file.kind != .HostFile && file.kind != .Memfd) || file.host_fd < 0 { return -19; }
                    if (a5 & (PAGE_SIZE-1)) != 0 || a5 > 0x7fffffffffffffff-len { return EINVAL; }
                    if file.kind == .Memfd {
                        let id = file.memfd_id;
                        if id < 0 || id >= knix_darwin_fs::MAX_MEMFDS || !fs.memfd_slots[id].active { return EBADF; }
                        if !knix_darwin_fs::shared_range(a5,a1,fs.memfd_slots[id].len as u64) { return EINVAL; }
                    }
                    writable = !file.read_only && (file.flags&3) == 2;
                    if (file.flags&3) == 1 || (!writable && (prot & knix_darwin_rt::PROT_WRITE) != 0) { return EACCES; }
                    host = file.host_fd;
                }
            }
            let base = knix_darwin_rt::sys_mmap(if is_fixed { a0 } else { 0 },len,prot,flags,host,
                if is_anon || video_slot!=0 { 0 } else { a5 as i64 });
            if base == knix_darwin_rt::MAP_FAILED { return knix_darwin_rt::last_linux_errno(); }
            if is_fixed {
                knix_darwin_text::drop_segments(regs,st.segments,base,base+len);
                knix_anon::change(st.anonymous,base,base+len);
            }
            knix_execution::own_mapping(st.mappings,base,base+len);
            st.shared.entries.push(knix_execution::SharedView {base,base+len,writable,video_slot,base+a1});
            return base as! i64;
        }
        if (a3&3) != 2 { return EINVAL; }
        var dflags = knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON;
        if is_fixed { dflags |= knix_darwin_rt::MAP_FIXED; }
        let init_prot = if (prot & knix_darwin_rt::PROT_EXEC) != 0 || !is_anon {
            knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE
        } else { prot };
        // Keep relocated partial pages within reach of PC-relative instructions.
        let adjacent = !is_fixed && !is_anon && a5 == 0 && (prot & knix_darwin_rt::PROT_EXEC) != 0;
        let pending = !is_fixed && is_anon && prot == 0;
        let reserve = if adjacent || pending { knix_darwin_text::LIB_EXTRA } else { 0 };
        let mp = knix_darwin_rt::sys_mmap(if is_fixed { a0 } else { 0 }, len+reserve, init_prot, dflags, -1, 0);
        if mp == knix_darwin_rt::MAP_FAILED { return ENOMEM; }
        if is_fixed {
            // The old mapping has already been replaced even if populating
            // the new one fails and leaves a hole.
            knix_darwin_text::drop_segments(regs,st.segments,mp,mp+len);
            knix_execution::remove_shared(st.shared,mp,mp+len);
            knix_execution::forget_mapping(st.mappings,mp,mp+len);
            knix_anon::change(st.anonymous,mp,mp+len);
        }
        var retained = false;
        defer { if reserve != 0 && !retained { let _ = knix_darwin_rt::sys_munmap(mp+len,reserve); } }
        if pending {
            knix_darwin_text::release_pending(regs);
            regs.pending_start = mp;
            regs.pending_end = mp+len;
            retained = true;
        }
        if adjacent && knix_darwin_rt::sys_mprotect(mp+len,reserve,knix_darwin_rt::PROT_NONE) != 0 {
            let _ = knix_darwin_rt::sys_munmap(mp,len);
            return ENOMEM;
        }
        if !is_anon {
            let fd = (a4 & 0xffffffff) as! i32 as i64;
            if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { let _ = knix_darwin_rt::sys_munmap(mp, len); return EBADF; }
            let e: const knix_darwin_fs::FdEntry& = fs.fds[fd];
            if e.kind == .SnapshotFile {
                let snap = knix_resources::file_bytes(files, knix_resources::FileId { e.snap_id }, a5, len as i64);
                if snap.len > 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(mp, snap[0], snap.len as u64); }
            } else if e.kind == .HostFile || (e.kind == .Memfd && e.host_fd >= 0) {
                var fbuf: u8[>..] = [];
                fbuf.resize(min(len, 65536) as i64, 0);
                var pos: u64 = 0;
                while pos < len {
                    let chunk = min(65536, len - pos);
                    let r = knix_darwin_rt::sys_pread(e.host_fd, fbuf[0], chunk, (a5 + pos) as i64);
                    if r <= 0 { break; }
                    let _ = knix_darwin_rt::knix_darwin_write_mem(mp + pos, fbuf[0], r as u64);
                    pos += r as u64;
                }
            } else if e.kind == .Memfd {
                let mid = e.memfd_id;
                if mid >= 0 && (mid as i64) < knix_darwin_fs::MAX_MEMFDS && fs.memfd_slots[mid].active {
                    let slen = fs.memfd_slots[mid].len as u64;
                    if a5 < slen {
                        let avail = min(len, slen - a5);
                        if avail > 0 {
                            let moff = fs.memfd_slots[mid].off + (a5 as i64);
                            let _ = knix_darwin_rt::knix_darwin_write_mem(mp, fs.memfd_pool[moff], avail);
                        }
                    }
                }
            } else {
                let _ = knix_darwin_rt::sys_munmap(mp, len);
                return EBADF;
            }
        }
        if (prot & knix_darwin_rt::PROT_EXEC) != 0 {
            var cbuf: u8[>..] = [];
            cbuf.resize(len as i64, 0);
            let _ = knix_darwin_rt::knix_darwin_read_mem(cbuf[0], mp, len);
            if !is_anon && a5 != 0 && prot == knix_darwin_text::EXEC_PAGE && regs.wide[0] != 0 {
                if !knix_darwin_text::map_code(regs,cbuf[..],mp,len,st.stub_va,false,0,false) {
                    let _ = knix_darwin_rt::sys_munmap(mp,len);
                    return EACCES;
                }
                knix_execution::own_mapping(st.mappings,mp,mp+len);
                return mp as! i64;
            }
            if !is_anon && a5 == 0 && len >= 64 && cbuf[..6] == "\x7fELF\x02\x01" &&
               read_le16(cbuf[..],16) == 3 && read_le16(cbuf[..],18) == knix_elf::AARCH64 {
                if knix_darwin_text::map_library(regs,cbuf[..],mp,len,st.stub_va,adjacent) {
                    knix_execution::own_mapping(st.mappings,mp,mp+len);
                    retained = true;
                    return mp as! i64;
                }
                let _ = knix_darwin_rt::sys_munmap(mp,len);
                return EACCES;
            }
            let _, ok = knix_arm64_user::validate_and_patch_segment(cbuf[..], mp, st.stub_va);
            if !ok { let _ = knix_darwin_rt::sys_munmap(mp, len); return EACCES; }
            let _ = knix_darwin_rt::knix_darwin_write_mem(mp, cbuf[0], len);
        }
        if init_prot != prot {
            if knix_darwin_rt::sys_mprotect(mp,len,prot) != 0 {
                let _ = knix_darwin_rt::sys_munmap(mp,len);
                return EACCES;
            }
        }
        if (prot & knix_darwin_rt::PROT_EXEC) != 0 {
            knix_darwin_rt::sys_icache_invalidate(mp, len);
        }
        knix_execution::own_mapping(st.mappings,mp,mp+len);
        if is_anon { knix_anon::append(st.anonymous,mp,mp+len,prot); }
        return mp as! i64;
    }
    if nr == 215 {
        // Preserve partially occupied host pages except for known mmap tail padding.
        if a1 == 0 || a0 > 0xffffffffffffffff-(PAGE_SIZE-1) || a1 > 0xffffffffffffffff-a0 { return EINVAL; }
        let start = align_up(a0, PAGE_SIZE);
        let end = knix_execution::shared_unmap_end(st.shared,start,a0+a1,align_down(a0+a1,PAGE_SIZE));
        if end <= start { return 0; }
        if knix_darwin_rt::sys_munmap(start, end-start) != 0 { return EINVAL; }
        knix_execution::forget_mapping(st.mappings,start,end);
        knix_execution::remove_shared(st.shared,start,end);
        knix_anon::change(st.anonymous,start,end);
        knix_darwin_text::drop_segments(regs,st.segments,start,end);
        knix_darwin_text::drop_libraries(regs,start,end);
        return 0;
    }
    if nr == 226 {
        let prot = (a2 & 7) as i32;
        if (prot & knix_darwin_rt::PROT_WRITE) != 0 && (prot & knix_darwin_rt::PROT_EXEC) != 0 { return EACCES; }
        if a1 == 0 { return 0; }
        if a1 > 0xffffffffffffffff-a0 || a0+a1 > 0xffffffffffffffff-(PAGE_SIZE-1) { return EINVAL; }
        if !knix_execution::allows_shared_protection(st.shared,align_down(a0,PAGE_SIZE),align_up(a0+a1,PAGE_SIZE),
            (prot & knix_darwin_rt::PROT_WRITE) != 0,(prot & knix_darwin_rt::PROT_EXEC) != 0) { return EACCES; }
        // Sub-16 KiB PROT_NONE guard-page mprotect must not strip permissions from live sibling 4 KiB pages.
        if prot == knix_darwin_rt::PROT_NONE {
            let start = align_up(a0, PAGE_SIZE);
            let end = align_down(a0 + a1, PAGE_SIZE);
            if end <= start { return 0; }
            let rc = knix_darwin_rt::sys_mprotect(start, end - start, prot);
            if rc == 0 { knix_anon::change(st.anonymous,start,end,prot); }
            return if rc == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
        }
        let start = align_down(a0, PAGE_SIZE);
        let end = align_up(a0 + a1, PAGE_SIZE);
        let len = end - start;
        if (prot & knix_darwin_rt::PROT_EXEC) != 0 {
            if knix_darwin_rt::sys_mprotect(start,len,knix_darwin_text::WRITE_PAGE) != 0 { return EACCES; }
            var cbuf: u8[>..] = [];
            cbuf.resize(len as i64, 0);
            let _ = knix_darwin_rt::knix_darwin_read_mem(cbuf[0], start, len);
            if regs.wide[0] != 0 {
                if !knix_darwin_text::prepare_pages(regs,st.segments,cbuf[..],start,st.stub_va) { return EACCES; }
            } else {
                let _, ok = knix_arm64_user::validate_and_patch_segment(cbuf[..], start, st.stub_va);
                if !ok { return EACCES; }
            }
            let _ = knix_darwin_rt::knix_darwin_write_mem(start, cbuf[0], len);
        }
        let rc = knix_darwin_rt::sys_mprotect(start, len, prot);
        if rc == 0 { knix_anon::change(st.anonymous,start,end,prot); }
        if rc == 0 && (prot & knix_darwin_rt::PROT_EXEC) != 0 { knix_darwin_rt::sys_icache_invalidate(start, len); }
        return if rc == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
    }
    if nr == 232 { return resident_pages(st.mappings,a0,a1,a2); }
    if nr == 233 {
        // Darwin guest pages have no lazy-free state. Never claim that a
        // MADV_FREE request was applied when the mapping stays resident.
        if a2 == 8 { return EINVAL; }
        return if a2 == 4 { knix_anon::discard(st.anonymous,a0,a1) } else { 0 };
    }

    if nr == 93 && st.threads.group.active > 1 {
        knix_darwin_threads::finish(st.threads,(a0&255) as i64);
        return 0;
    }
    if nr == 93 || nr == 94 {
        st.exited = true;
        st.exit_code = (a0 & 0xff) as i64;
        return 0;
    }
    if nr == 90 || nr == 91 {
        if !guest_ptr_ok(a0,8) { return EFAULT; }
        var hdr: u8[8] = [0;8];
        let _ = knix_darwin_rt::knix_darwin_read_mem(hdr[0],a0,8);
        let version = read_le32(hdr[..],0);
        let tid = read_le32(hdr[..],4);
        if version != 0x19980330 && version != 0x20071026 && version != 0x20080522 {
            knix_darwin_fs::put_le32(hdr[..],0,0x20080522);
            let _ = knix_darwin_rt::knix_darwin_write_mem(a0,hdr[0],4);
            return if nr == 90 && a1 == 0 { 0 } else { EINVAL };
        }
        if tid != 0 && tid != (st.threads.group.entries[st.threads.current].id as u32) { return EPERM; }
        let size: u64 = if version == 0x19980330 { 12 } else { 24 };
        if !guest_ptr_ok(a1,size) { return EFAULT; }
        let rights: knix_user_ns::Rights& = st.threads.slots[st.threads.current].rights;
        var raw: u8[24] = [0;24];
        if nr == 90 {
            knix_darwin_fs::put_le32(raw[..],0,rights.effective);
            knix_darwin_fs::put_le32(raw[..],4,rights.permitted);
            let _ = knix_darwin_rt::knix_darwin_write_mem(a1,raw[0],size);
        } else {
            let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0],a1,size);
            for i in 8..24 { if raw[i] != 0 { return EPERM; } }
            if !knix_user_ns::restrict(rights,read_le32(raw[..],0),read_le32(raw[..],4)) { return EPERM; }
        }
        return 0;
    }
    if nr == 158 && fs.scope.owner != 0 { return if (a0 as! i32) < 0 { EINVAL } else { 0 }; }
    if nr == 159 && fs.scope.owner != 0 { return EPERM; }
    if nr == 97 {
        if a0 != knix_user_ns::NEWUSER || st.threads.group.active != 1 { return EINVAL; }
        if !knix_user_ns::eligible(fs.scope,st.creds) { return EPERM; }
        enter_user_scope(st,fs);
        return 0;
    }
    if nr == 220 {
        if (a0 & 0x10000) != 0 {
            if ((a0 & 0x100000) != 0 && !guest_ptr_ok(a2,4)) ||
               ((a0 & 0x1200000) != 0 && a4 != 0 && !guest_ptr_ok(a4,4)) ||
               ((a0 & 0x1000000) != 0 && a4 == 0) { return EFAULT; }
            return knix_darwin_threads::clone_thread(st.threads,regs);
        }
        // A new user scope owns its first PID scope. Further PID scopes
        // require explicit, revocable authority in the caller's user scope.
        let fresh_pid = (a0 & knix_pid_ns::NEWPID) != 0;
        if fresh_pid && st.pids.outer_init != 0 { return -28; }
        if fresh_pid && (a0 & knix_user_ns::NEWUSER) == 0 &&
           (st.threads.slots[st.threads.current].rights.effective & knix_user_ns::CREATE_PID_NS) == 0 { return EPERM; }
        let user_scope = (a0 & knix_user_ns::NEWUSER) != 0;
        let shared_fs = (a0 & 0x200) != 0;
        if shared_fs && ((a0 & 0x4100) != 0x4100 || st.threads.group.active != 1 || st.share_fs) { return EINVAL; }
        if (a0 & ~(0x13843ff | knix_user_ns::NEWUSER | knix_pid_ns::NEWPID)) != 0 || (a0 & 255) != 17 { return EINVAL; }
        if user_scope && !knix_user_ns::eligible(fs.scope,st.creds) { return EPERM; }
        let vfork = (a0 & 0x4000) != 0;
        if (a0 & 0x100) != 0 && !vfork { return EINVAL; }
        if ((a0 & 0x100000) != 0 && !guest_ptr_ok(a2,4)) ||
           ((a0 & 0x1000000) != 0 && !guest_ptr_ok(a4,4)) { return EFAULT; }
        // Match knix's COW vfork model. The private pipe is not a guest FD.
        var sync: i32[2] = [-1,-1];
        if vfork && knix_darwin_rt::sys_pipe(sync) != 0 { return knix_darwin_rt::last_linux_errno(); }
        let parent = knix_darwin_rt::sys_getpid();
        let pid = knix_darwin_rt::sys_fork();
        if pid < 0 {
            let err = knix_darwin_rt::last_linux_errno();
            if vfork { for fd in sync { let _ = knix_darwin_rt::sys_close(fd); } }
            return err;
        }
        if pid == 0 {
            knix_darwin_fs::reap_rights(fs,true);
            // fork clears the host alarm. Bound blocking calls in descendants
            // by the original guest deadline, even after their parent exits.
            if st.deadline_ms > 0 {
                let remaining = st.deadline_ms-knix_darwin_rt::monotonic_ms();
                let _ = knix_darwin_rt::sys_alarm((max(0,remaining)/1000+2) as u32);
            }
            if st.vfork_notify >= 0 { let _ = knix_darwin_rt::sys_close(st.vfork_notify); }
            if vfork { let _ = knix_darwin_rt::sys_close(sync[0]); }
            st.vfork_notify = sync[1];
            st.share_fs = shared_fs;
            st.death_parent = 0; st.death_signal = 0;
            st.child_pid = 0; st.child_pending = false; st.terminal_members = [TerminalMember {};64];
            st.alarm.expires = 0;
            st.alarm.delivery_tid = 0;
            let host_pid = knix_darwin_rt::sys_getpid();
            st.inbox = register_member(st, host_pid);
            if (a0 & 0x80000) != 0 { regs.tpidr = a3; }
            st.pids = knix_pid_ns::child(st.pids,parent,host_pid,fresh_pid);
            publish_peer(st,fs);
            knix_darwin_threads::reset(st.threads,guest_pid(st));
            if user_scope { enter_user_scope(st,fs); }
            if (a0 & 0x1000000) != 0 { knix_darwin_threads::put_tid(a4,guest_pid(st)); }
            if a1 != 0 { regs.sp = a1; }
        } else {
            let _ = register_member(st, pid);
            if (a0 & 0x100000) != 0 { knix_darwin_threads::put_tid(a2,pid); }
            if vfork {
                let _ = knix_darwin_rt::sys_close(sync[1]);
                var token: u8 = 0;
                while true {
                    let n = knix_darwin_rt::sys_read(sync[0],token,1);
                    if n < 0 && knix_darwin_rt::knix_darwin_errno() == 4 { continue; }
                    if n <= 0 { break; }
                    if shared_fs && token == 1 { seal_root(fs); }
                }
                let _ = knix_darwin_rt::sys_close(sync[0]);
            }
        }
        return pid as i64;
    }
    if nr == 435 { return ENOSYS; }
    if nr == 95 {
        // waitid(P_ALL / P_PID, ..., WEXITED [| WNOHANG], NULL).
        // Do not consume a child for unsupported WNOWAIT requests.
        if a0 > 1 || (a0 == 1 && (a1 as! i32) <= 0) || (a3&~1)!=4 || a4!=0 { return EINVAL; }
        if !guest_ptr_ok(a2,128) { return EFAULT; }
        var info: u8[128] = [0;128];
        var status: i32 = 0;
        let target: i32 = if a0 == 0 { -1 } else { a1 as! i32 };
        let nonblock = (a3&1)!=0;
        let concurrent = st.threads.group.active > 1;
        st.threads.slots[st.threads.current].polling = false;
        var pid: i32 = 0;
        if st.child_pid > 0 && (target == -1 || target == st.child_pid) {
            pid = st.child_pid;
            status = st.child_status;
            st.child_pid = 0;
            st.child_pending = false;
        } else {
            pid = knix_darwin_rt::sys_waitpid(target,status,if nonblock || concurrent { 1 } else { 0 });
            if pid > 0 && (status & 127) != 127 { forget_member(st,pid); }
        }
        if pid < 0 { return knix_darwin_rt::last_linux_errno(); }
        if pid == 0 && !nonblock {
            st.threads.slots[st.threads.current].polling = true;
            return 0;
        }
        if pid > 0 {
            let sig = status&127;
            let code: u64 = if sig == 0 { 1 } else if (status&128)!=0 { 3 } else { 2 };
            knix_darwin_fs::put_le32(info[..],0,17);
            knix_darwin_fs::put_le32(info[..],8,code);
            knix_darwin_fs::put_le32(info[..],16,pid as u64);
            knix_darwin_fs::put_le32(info[..],20,st.creds.user.real);
            knix_darwin_fs::put_le32(info[..],24,if sig == 0 { ((status>>8)&255) as u64 } else { sig as u64 });
        }
        let _ = knix_darwin_rt::knix_darwin_write_mem(a2,info[0],128);
        return 0;
    }
    if nr == 260 {
        var wstat: i32 = 0;
        let requested = (a0 & 0xffffffff) as! i32;
        var got: i32 = 0;
        if st.child_pid > 0 && (requested == -1 || requested == st.child_pid) {
            got = st.child_pid;
            wstat = st.child_status;
            st.child_pid = 0;
            st.child_pending = false;
        } else {
            got = knix_darwin_rt::sys_waitpid(requested,wstat,(a2 & 0xffffffff) as! i32);
            if got > 0 && (wstat & 127) != 127 {
                forget_member(st,got);
            }
            if got > 0 && wstat == 0x127f { wstat = 0x147f; } // Darwin TSTP 18 -> Linux 20
            if got > 0 && wstat == 0x117f { wstat = 0x137f; } // Darwin STOP 17 -> Linux 19
        }
        if got < 0 { return knix_darwin_rt::last_linux_errno(); }
        if a1 != 0 {
            var raw: u8[4] = [0; 4];
            knix_darwin_fs::put_le32(raw[..], 0, wstat as! u64);
            let _ = knix_darwin_rt::knix_darwin_write_mem(a1, raw[0], 4);
        }
        return got as i64;
    }
    if nr == 178 { return st.threads.group.entries[st.threads.current].id; }
    if nr == 172 { return guest_pid(st) as i64; }
    if nr == 173 { return st.pids.parent; }
    if nr == 148 || nr == 150 {
        let ids = if nr == 148 { st.creds.user } else { st.creds.group };
        let values = [ids.real,ids.effective,ids.saved];
        for i in 3 {
            if !guest_ptr_ok(regs.x[i],4) { return EFAULT; }
            var raw: u8[4] = [0;4];
            knix_darwin_fs::put_le32(raw[..],0,values[i]);
            let _ = knix_darwin_rt::knix_darwin_write_mem(regs.x[i],raw[0],4);
        }
        return 0;
    }
    if nr == 174 { return st.creds.user.real as i64; }
    if nr == 175 { return st.creds.user.effective as i64; }
    if nr == 176 { return st.creds.group.real as i64; }
    if nr == 177 { return st.creds.group.effective as i64; }
    if nr == 96 {
        if a0 != 0 && !guest_ptr_ok(a0,4) { return EFAULT; }
        st.threads.group.entries[st.threads.current].clear_tid = a0;
        return st.threads.group.entries[st.threads.current].id;
    }
    if nr == 99 { return 0; }
    if nr == 160 {
        var u: u8[390] = [0; 390];
        let sysname = "Linux";
        let nodename = fs.net.pod.hostname[..];
        let release = "6.12.0-knix";
        let version = "#1 SMP Knix Zero-HV";
        let mach = "aarch64";
        for i in sysname.len { u[i] = sysname[i]; }
        for i in nodename.len { u[65 + i] = nodename[i]; }
        for i in release.len { u[130 + i] = release[i]; }
        for i in version.len { u[195 + i] = version[i]; }
        for i in mach.len { u[260 + i] = mach[i]; }
        let _ = knix_darwin_rt::knix_darwin_write_mem(a0, u[0], 390);
        return 0;
    }
    // Linux arm64 gettimeofday accepts either pointer independently.
    if nr == 169 {
        if a0 != 0 {
            if !guest_ptr_ok(a0,16) { return EFAULT; }
            var ts = knix_darwin_rt::DarwinTimespec {};
            if knix_darwin_rt::sys_clock_gettime(knix_darwin_rt::D_CLOCK_REALTIME,ts) != 0 { return EINVAL; }
            var tv: u8[16] = [0;16];
            knix_darwin_fs::put_le64(tv[..],0,ts.sec as! u64);
            knix_darwin_fs::put_le64(tv[..],8,(ts.nsec/1000) as! u64);
            let _ = knix_darwin_rt::knix_darwin_write_mem(a0,tv[0],16);
        }
        if a1 != 0 {
            if !guest_ptr_ok(a1,8) { return EFAULT; }
            var utc: u8[8] = [0;8];
            let _ = knix_darwin_rt::knix_darwin_write_mem(a1,utc[0],8);
        }
        return 0;
    }
    if nr == 113 || nr == 114 {
        var ts = knix_darwin_rt::DarwinTimespec {};
        let clk = if a0 == 0 { knix_darwin_rt::D_CLOCK_REALTIME } else { knix_darwin_rt::D_CLOCK_MONOTONIC };
        if nr == 114 { ts.sec = 0; ts.nsec = 1; }
        else if knix_darwin_rt::sys_clock_gettime(clk, ts) != 0 { return EINVAL; }
        var raw: u8[16] = [0; 16];
        knix_darwin_fs::put_le64(raw[..], 0, ts.sec as! u64);
        knix_darwin_fs::put_le64(raw[..], 8, ts.nsec as! u64);
        let _ = knix_darwin_rt::knix_darwin_write_mem(a1, raw[0], 16);
        return 0;
    }
    if nr == 101 || nr == 115 {
        let req_va = if nr == 101 { a0 } else { a2 };
        if !guest_ptr_ok(req_va,16) { return EFAULT; }
        var raw: u8[16] = [0; 16];
        let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0], req_va, 16);
        var ts = knix_darwin_rt::DarwinTimespec { sec: read_le64(raw[..], 0) as! i64, nsec: read_le64(raw[..], 8) as! i64 };
        if ts.sec < 0 || ts.nsec < 0 || ts.nsec >= 1000000000 { return EINVAL; }
        knix_darwin_threads::park_sleep(st.threads,ts.sec,ts.nsec,nr == 115 && (a1 & 1) != 0,nr == 115 && a0 == 0);
        return 0;
    }
    if nr == 279 {
        // Linux arm64 memfd_create(name, flags) — in-process bounded ashmem/memfd backing (Seatbelt-safe).
        var mname: u8[>..] = [];
        if !knix_darwin_fs::read_guest_cstr(a0, mname, 249) { return EFAULT; }
        if (a1 & ~3) != 0 { return EINVAL; } // allow MFD_CLOEXEC (1) | MFD_ALLOW_SEALING (2)
        let slot = knix_darwin_fs::alloc_fd(fs);
        if slot < 0 { return EMFILE; }
        let mid = knix_darwin_fs::memfd_alloc(fs);
        if mid < 0 { return EMFILE; }
        fs.fds[slot] = knix_darwin_fs::FdEntry {
            kind: .Memfd,
            host_fd: knix_darwin_fs::anonymous_file(fs), flags: 2,
            cloexec: (a1 & 1) != 0,
            memfd_id: mid,
        };
        knix_darwin_fs::fstr_set(fs.fds[slot].guest_path, str("/memfd:", mname[..])[..]);
        return slot;
    }
    if nr == 278 {
        let n = min(a1, 65536) as i64;
        if n == 0 { return 0; }
        var buf: u8[>..] = [];
        buf.resize(n, 0);
        var off: i64 = 0;
        while off < n {
            let chunk = min(256, n - off) as u64;
            if knix_darwin_rt::sys_getentropy(buf[off], chunk) != 0 { return EIO; }
            off += chunk as i64;
        }
        let _ = knix_darwin_rt::knix_darwin_write_mem(a0, buf[0], n as u64);
        return n;
    }
    if nr == 102 || nr == 103 {
        if a0 != 0 { return EOPNOTSUPP; }
        if nr == 102 && a1 == 0 { return EFAULT; }
        return alarm_syscall(st.alarm,nr == 103,a1,if nr == 103 { a2 } else { a1 });
    }
    if nr == 167 {
        // PR_SET_PDEATHSIG and PR_GET_PDEATHSIG. Restrict registration to
        // signals supported by guest delivery, including Linux SIGPWR.
        if a0 == 1 {
            if a1 >= SIGNAL_SLOTS as u64 { return EINVAL; }
            if a1 != 0 && a1 != 9 && a1 != 30 && !routed_signal(a1 as i64) { return EINVAL; }
            st.death_signal = a1 as i32;
            st.death_parent = if a1 == 0 { 0 } else { knix_darwin_rt::sys_getppid() };
            return 0;
        }
        if a0 == 2 {
            if !guest_ptr_ok(a1,4) { return EFAULT; }
            var sig: u8[4] = [0;4];
            knix_darwin_fs::put_le32(sig[..],0,st.death_signal as u64);
            let _ = knix_darwin_rt::knix_darwin_write_mem(a1,sig[0],4);
            return 0;
        }
        if a0 == 21 { return if head == 0 { 0 } else { 2 }; }
        if a0 == 22 && a1 == 2 { return install_filter(st,0,a2); }
        if a0 == 15 || a0 == 16 {
            if !guest_ptr_ok(a1,16) { return EFAULT; }
            let ctx: knix_darwin_threads::Context& = st.threads.slots[st.threads.current];
            if a0 == 15 {
                var name: u8[>..] = [];
                let _ = knix_darwin_fs::read_guest_cstr(a1,name,15);
                for i in 16 { ctx.name[i] = if i < name.len { name[i] } else { 0 }; }
            } else {
                let _ = knix_darwin_rt::knix_darwin_write_mem(a1,ctx.name[0],16);
            }
            return 0;
        }
        // The loader never grants file capabilities or changes UID/GID on
        // exec. This invariant is permanent, including across fork/exec.
        if a0 == 38 || a0 == 39 {
            if a2 != 0 || a3 != 0 || a4 != 0 { return EINVAL; }
            if a0 == 38 { return if a1 == 1 { 0 } else { EINVAL }; }
            return if a1 == 0 { 1 } else { EINVAL };
        }
        // Android Bionic prctl(PR_SET_VMA = 0x53564d41, PR_SET_VMA_ANON_NAME = 0, addr, len, name)
        if a0 == 0x53564d41 {
            if a1 != 0 || a3 > 0xffffffffffffffff - a2 { return EINVAL; }
            return 0;
        }
        // Never claim to have installed an unsupported process restriction.
        return EINVAL;
    }
    if nr == 134 || nr == 135 {
        let size: u64 = if nr == 134 { 32 } else { 8 };
        if a3 != 8 { return EINVAL; }
        if a1 != 0 && !guest_ptr_ok(a1,size) { return EFAULT; }
        if a2 != 0 && !guest_ptr_ok(a2,size) { return EFAULT; }
        var next: u8[32] = [0;32];
        var prev: u8[32] = [0;32];
        if a1 != 0 { let _ = knix_darwin_rt::knix_darwin_read_mem(next[0],a1,size); }
        if nr == 134 {
            if a0 == 0 || a0 > 64 || (a1 != 0 && !knix_execution::can_catch(a0)) { return EINVAL; }
            let i = a0 as i64;
            knix_darwin_fs::put_le64(prev[..],0,st.actions.handlers[i]);
            knix_darwin_fs::put_le64(prev[..],8,st.actions.flags[i]);
            knix_darwin_fs::put_le64(prev[..],16,st.actions.restorers[i]);
            knix_darwin_fs::put_le64(prev[..],24,st.actions.masks[i]);
            if a1 != 0 {
                knix_execution::set_signal_action(st.actions,a0,read_le64(next[..],0),read_le64(next[..],8),
                    read_le64(next[..],16),knix_execution::signal_mask_after(0,read_le64(next[..],24),2));
            }
        } else {
            let ctx: knix_darwin_threads::Context& = st.threads.slots[st.threads.current];
            knix_darwin_fs::put_le64(prev[..],0,ctx.blocked);
            if a1 != 0 {
                if a0 > 2 { return EINVAL; }
                ctx.blocked = knix_execution::signal_mask_after(ctx.blocked,read_le64(next[..],0),a0);
            }
        }
        if a2 != 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(a2,prev[0],size); }
        return 0;
    }
    if nr == 132 || nr == 124 { return 0; }
    if nr == 261 {
        if a3 != 0 {
            var rl: u8[16] = [0; 16];
            let lim: u64 = if a1 == 7 { knix_darwin_fs::MAX_FDS as u64 } else if a1 == 3 { GUEST_STACK_SIZE } else { 0xffffffffffffffff };
            knix_darwin_fs::put_le64(rl[..], 0, lim);
            knix_darwin_fs::put_le64(rl[..], 8, lim);
            if !guest_ptr_ok(a3,16) || !knix_darwin_rt::checked_copyout(a3,rl[..]) { return EFAULT; }
        }
        return 0;
    }
    if nr == 120 || nr == 121 || nr == 141 {
        if nr == 141 && a0 != 0 { return EINVAL; }
        let tid = if nr == 141 { a1 } else { a0 };
        let slot = if tid == 0 { st.threads.current } else { knix_execution::thread_slot(st.threads.group,tid) };
        if slot < 0 { return -3; }
        let params = st.threads.group.entries[slot].scheduling;
        if nr == 141 { return 20-params.nice; }
        if nr == 120 {
            if params.policy != .Other { return -95; }
            return 0;
        }
        if !guest_ptr_ok(a1,4) { return EFAULT; }
        var param: u8[4] = [0;4];
        knix_darwin_fs::put_le32(param[..],0,params.priority as u64);
        let _ = knix_darwin_rt::knix_darwin_write_mem(a1,param[0],4);
        return 0;
    }
    if nr == 123 {
        let count = knix_darwin_rt::online_cpus();
        let size = ((count+63)/64)*8;
        if a1 < size as u64 || (a1&7) != 0 { return EINVAL; }
        if a0 != 0 && knix_execution::thread_slot(st.threads.group,a0) < 0 { return ESRCH; }
        if !guest_ptr_ok(a2,size as u64) { return EFAULT; }
        var mask: u8[>..] = [];
        for i in size {
            let bits = min(8,max(0,count-i*8));
            mask.push(((1 << bits)-1) as u8);
        }
        if !knix_darwin_rt::checked_copyout(a2,mask[..]) { return EFAULT; }
        return size;
    }
    if nr == 98 {
        if !guest_ptr_ok(a0,4) || ((a1&127) == 0 || (a1&127) == 9) && a3 != 0 && !guest_ptr_ok(a3,16) { return EFAULT; }
        return knix_darwin_threads::futex(st.threads,a0,a1,a2,a3,a5);
    }

    if nr == 221 {
        // execve(pathname, argv, envp)
        var raw_p: u8[>..] = [];
        if !knix_darwin_fs::read_guest_cstr(a0, raw_p) { return EFAULT; }
        var norm_p: u8[>..] = [];
        if !knix_darwin_fs::normalize_guest_path(knix_darwin_fs::fstr_view(fs.cwd), raw_p[..], norm_p) { return ENOENT; }
        if norm_p[..] == "/proc/self/exe" {
            let target = knix_darwin_fs::fstr_view(fs.exe_path);
            if target.len == 0 || target[0] != 47 { return ENOENT; }
            norm_p.clear();
            norm_p.append(target);
        }
        var new_argv_buf: u8[>..] = [];
        var new_argv_s: i64[>..] = [];
        var new_argv_e: i64[>..] = [];
        if a1 != 0 {
            var ptr_b: u8[8] = [0; 8];
            for idx in 128 {
                let _ = knix_darwin_rt::knix_darwin_read_mem(ptr_b[0], a1 + (idx as u64) * 8, 8);
                let p = read_le64(ptr_b[..], 0);
                if p == 0 { break; }
                var s: u8[>..] = [];
                if !knix_darwin_fs::read_guest_cstr(p, s) { return EFAULT; }
                new_argv_s.push(new_argv_buf.len);
                new_argv_buf.append(s[..]);
                new_argv_e.push(new_argv_buf.len);
            }
        }
        var new_env_buf: u8[>..] = [];
        var new_env_s: i64[>..] = [];
        var new_env_e: i64[>..] = [];
        if a2 != 0 {
            var ptr_b: u8[8] = [0; 8];
            for idx in 128 {
                let _ = knix_darwin_rt::knix_darwin_read_mem(ptr_b[0], a2 + (idx as u64) * 8, 8);
                let p = read_le64(ptr_b[..], 0);
                if p == 0 { break; }
                var s: u8[>..] = [];
                if !knix_darwin_fs::read_guest_cstr(p, s) { return EFAULT; }
                new_env_s.push(new_env_buf.len);
                new_env_buf.append(s[..]);
                new_env_e.push(new_env_buf.len);
            }
        }
        var img: u8[>..] = [];
        let vent, vst = knix_resources::resolve_path(files, knix_resources::DirectoryId {}, norm_p[..]);
        if vst == .Found && vent.kind == .File {
            let sz = knix_resources::file_size(files, knix_resources::FileId { vent.resource });
            img.append(knix_resources::file_bytes(files, knix_resources::FileId { vent.resource }, 0, sz));
        } else if !knix_darwin_fs::read_mount_whole_file(fs, norm_p[..], PROGRAM_LIMIT, img) {
            return ENOENT;
        }
        var exec_img = LoadedImage {};
        if !load_owned_elf(img, exec_img) { return EACCES; }
        var iimg = LoadedImage {};
        var committed = false;
        defer {
            if !committed {
                unmap_loaded_image(iimg);
                unmap_loaded_image(exec_img);
            }
        }
        var entry_pc = exec_img.entry;
        var interp_base: u64 = 0;
        if exec_img.interp_path.len > 0 {
            var ib: u8[>..] = [];
            let ie, is_ = knix_resources::resolve_path(files, knix_resources::DirectoryId {}, exec_img.interp_path[..]);
            if is_ == .Found && ie.kind == .File {
                let sz = knix_resources::file_size(files, knix_resources::FileId { ie.resource });
                ib.append(knix_resources::file_bytes(files, knix_resources::FileId { ie.resource }, 0, sz));
            } else if !knix_darwin_fs::read_mount_whole_file(fs, exec_img.interp_path[..], knix_execution::MAX_IMAGE_BYTES, ib) {
                return ENOENT;
            }
            if !load_owned_elf(ib, iimg) { return EACCES; }
            entry_pc = iimg.entry;
            interp_base = iimg.load_bias;
        }
        let capacity = st.brk_limit-st.brk_base;
        let heap = knix_darwin_rt::sys_mmap(0,capacity,knix_darwin_rt::PROT_NONE,
            knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON,-1,0);
        if heap == knix_darwin_rt::MAP_FAILED { return ENOMEM; }
        defer { if !committed { let _ = knix_darwin_rt::sys_munmap(heap,capacity); } }
        let nstack = knix_darwin_rt::sys_mmap(0, GUEST_STACK_SIZE,
            knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE,
            knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON, -1, 0);
        if nstack == knix_darwin_rt::MAP_FAILED { return ENOMEM; }
        for fdi in knix_darwin_fs::MAX_FDS {
            if fs.fds[fdi].kind != .Free && fs.fds[fdi].cloexec { let _ = do_close(fs, fdi); }
        }
        var argv_slices: u8[:][>..] = [];
        for idx in new_argv_s.len { argv_slices.push(new_argv_buf[new_argv_s[idx]..new_argv_e[idx]]); }
        var env_slices: const u8[:][>..] = [];
        for idx in new_env_s.len { env_slices.push(new_env_buf[new_env_s[idx]..new_env_e[idx]]); }
        let gsp = build_initial_stack(nstack + GUEST_STACK_SIZE, argv_slices[..], env_slices[..], exec_img, interp_base, st.creds);
        knix_darwin_threads::reset(st.threads,guest_pid(st));
        if st.vfork_notify >= 0 {
            let _ = knix_darwin_rt::sys_close(st.vfork_notify);
            st.vfork_notify = -1;
            st.share_fs = false;
        }
        knix_darwin_fs::fstr_set(fs.exe_path, norm_p[..]);
        st.threads.slots[st.threads.current].rights = knix_user_ns::Rights {};
        knix_execution::reset_for_exec(st.actions);
        knix_darwin_threads::exec_name(st.threads,norm_p[..]);
        for r in 31 { regs.x[r] = 0; }
        knix_darwin_text::drop_segments(regs,st.segments,0,0xffffffffffffffff);
        knix_darwin_text::drop_libraries(regs,0,0xffffffffffffffff);
        replace_image(st,exec_img,iimg,nstack,heap,capacity);
        committed = true;
        knix_wide::bind(regs,exec_img.wide);
        st.text_start = exec_img.text_start;
        st.text_end = exec_img.text_end;
        knix_darwin_text::set_code_tails(regs,exec_img.tail,iimg.tail);
        regs.sp = gsp;
        regs.pc = entry_pc;
        regs.tpidr = 0;
        regs.nzcv = 0;
        for i in st.sysv_segments.len {
            if st.sysv_segments[i].id != 0 { let _ = release_segment(st.sysv_segments[i]); }
        }
        st.alarm = Alarm {};
        return 0;
    }
    if nr == 129 || nr == 130 || nr == 131 {
        let sig = (if nr == 131 { a2 } else { a1 }) as i32;
        if (fs.scope.owner != 0 || st.pids.init != 0) && nr == 129 && fd_arg(a0) != guest_pid(st) { return EPERM; }
        if nr == 129 && fd_arg(a0) < -1 {
            let target = fd_arg(a0);
            if target <= -PID_LIMIT || knix_darwin_rt::sys_getsid(0) != knix_darwin_rt::sys_getpid() { return EPERM; }
            if owned_group(st,(-target) as i32) == 0 { return ESRCH; }
            if sig != 18 && sig != 0 { return EPERM; }
            let rc = knix_darwin_rt::sys_kill(target as i32,if sig == 18 { 19 } else { 0 });
            return if rc == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
        }
        if sig == 0 && (nr != 129 || fd_arg(a0) <= 0) { return 0; }
        if nr == 129 {
            let target = if st.pids.init != 0 { knix_darwin_rt::sys_getpid() as i64 } else { fd_arg(a0) };
            let slot = member(st, target);
            if slot == 0 { return ESRCH; }
            var live: u8 = 0;
            let _ = knix_darwin_rt::knix_darwin_read_mem(live, slot, 1);
            if live == 0 { return ESRCH; }
            if sig == 0 { return 0; }
            if routed_signal(sig) {
                let _ = knix_darwin_rt::knix_darwin_write_mem(slot + (sig as u64), live, 1);
                return 0;
            }
            let host_sig = if sig == 18 { 19 } else if sig == 19 { 17 } else if sig == 20 { 18 } else { sig };
            let r = knix_darwin_rt::sys_kill(target as! i32, host_sig);
            return if r == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
        }
        return 0;
    }
    if nr == 154 && st.pids.init == 0 && fs.scope.owner == 0 {
        let pid = fd_arg(a0);
        let group = if fd_arg(a1) == 0 { pid as i32 } else { fd_arg(a1) as i32 };
        if !terminal_join(pid as i32,group,owned_group(st,group)) || pid == guest_pid(st) ||
           knix_darwin_rt::sys_getsid(0) != knix_darwin_rt::sys_getpid() { return EPERM; }
        let slot = member(st,pid);
        if slot == 0 { return ESRCH; }
        var live: u8 = 0;
        let _ = knix_darwin_rt::knix_darwin_read_mem(live,slot,1);
        if live == 0 { return ESRCH; }
        var free: i64 = -1;
        for i in st.terminal_members.len {
            let entry = st.terminal_members[i];
            if entry.pid == pid { return if entry.group == group { 0 } else { EPERM }; }
            if entry.pid == 0 && free < 0 { free = i; }
        }
        if free < 0 { return -11; }
        if knix_darwin_rt::sys_setpgid(pid as i32,group) != 0 { return knix_darwin_rt::last_linux_errno(); }
        st.terminal_members[free] = TerminalMember {pid as i32,group};
        return 0;
    }
    if nr == 155 && a0 == 0 && st.pids.init == 0 && fs.scope.owner == 0 &&
       knix_darwin_rt::sys_getsid(0) == knix_darwin_rt::sys_getpid() {
        return knix_darwin_rt::sys_getpgrp() as i64;
    }
    if nr == 154 || nr == 155 || nr == 156 || nr == 157 { return guest_pid(st) as i64; }
    if nr == 143 || nr == 144 || nr == 145 || nr == 146 || nr == 147 || nr == 149 || nr == 151 || nr == 152 {
        var change = knix_policy::CredentialChange {
            user:nr == 145 || nr == 146 || nr == 147 || nr == 151,
            first:a0 as! u32,second:a1 as! u32,third:a2 as! u32
        };
        if nr == 143 || nr == 145 { change.operation = .SetRealEffective; }
        if nr == 147 || nr == 149 { change.operation = .SetAll; }
        if nr == 151 || nr == 152 { change.operation = .SetFilesystem; }
        let prev = if change.user { st.creds.user.filesystem } else { st.creds.group.filesystem };
        let next, result = knix_policy::change_credentials(st.creds,change);
        if result == .Invalid { return EINVAL; }
        if result == .Denied { return -1; }
        // No credential change can introduce an ID outside a single-ID map.
        if fs.scope.owner != 0 && (next.user != st.creds.user || next.group != st.creds.group) {
            return if change.operation == .SetFilesystem { prev } else { EPERM };
        }
        if next.user.effective != st.creds.user.effective || next.group.effective != st.creds.group.effective ||
           next.user.filesystem != st.creds.user.filesystem || next.group.filesystem != st.creds.group.filesystem {
            st.death_parent = 0; st.death_signal = 0;
        }
        st.creds = next;
        return if change.operation == .SetFilesystem { prev } else { 0 };
    }
    if nr == 179 {
        var si: u8[112] = [0; 112];
        knix_darwin_fs::put_le64(si[..], 0, 1);
        let ram = knix_darwin_rt::host_counter("hw.memsize");
        let free = knix_darwin_rt::host_counter("vm.page_free_count") * PAGE_SIZE;
        knix_darwin_fs::put_le64(si[..], 32, ram);
        knix_darwin_fs::put_le64(si[..], 40, min(ram,free));
        knix_darwin_fs::put_le32(si[..], 104, 1);
        if !guest_ptr_ok(a0,112) || !knix_darwin_rt::checked_copyout(a0,si[..]) { return EFAULT; }
        return 0;
    }
    if nr == 211 || nr == 212 { return socket_message(st,fs,fd_arg(a0),a1,a2,nr == 211); }
    if nr == 199 {
        if (a0 & 0xffffffff) != 1 { return EAFNOSUPPORT; }
        var sv: i32[2] = [-1, -1];
        let base_t = (a1 & 0xf) as i32;
        let cloexec = (a1 & 0x80000) != 0;
        if !guest_ptr_ok(a3,8) { return EFAULT; }
        if a2 != 0 { return -93; }
        // Darwin lacks AF_UNIX SOCK_SEQPACKET. A connected local datagram
        // pair preserves message boundaries for reads and writes. Peer EOF
        // still requires distinct Linux handling.
        let transport = if base_t == 5 { knix_darwin_rt::D_SOCK_DGRAM } else { base_t };
        if knix_darwin_rt::sys_socketpair(knix_darwin_rt::D_AF_UNIX, transport, 0, sv) != 0 {
            return knix_darwin_rt::last_linux_errno();
        }
        for hfd in sv {
            if knix_darwin_rt::knix_darwin_fcntl_arg(hfd, knix_darwin_rt::D_F_SETFD, 1) < 0 ||
               ((a1 & 0x800) != 0 && knix_darwin_rt::knix_darwin_fcntl_arg(hfd, knix_darwin_rt::D_F_SETFL, knix_darwin_rt::D_O_NONBLOCK) < 0) {
                let err = knix_darwin_rt::last_linux_errno();
                for sock in sv { let _ = knix_darwin_rt::sys_close(sock); }
                return err;
            }
        }
        let s0 = knix_darwin_fs::alloc_fd(fs);
        if s0 < 0 { let _ = knix_darwin_rt::sys_close(sv[0]); let _ = knix_darwin_rt::sys_close(sv[1]); return EMFILE; }
        fs.fds[s0] = knix_darwin_fs::FdEntry { kind: .Socket, host_fd: sv[0], flags:2|(a1&0x800), cloexec: cloexec, local_pair:true, sock_domain: 1, sock_type: base_t };
        let s1 = knix_darwin_fs::alloc_fd(fs);
        if s1 < 0 { let _ = do_close(fs, s0); let _ = knix_darwin_rt::sys_close(sv[1]); return EMFILE; }
        fs.fds[s1] = knix_darwin_fs::FdEntry { kind: .Socket, host_fd: sv[1], flags:2|(a1&0x800), cloexec: cloexec, local_pair:true, sock_domain: 1, sock_type: base_t };
        stamp_packet(st,fs,fs.fds[s0].peer[..]);
        if fs.scope.depth == 0 {
            knix_darwin_fs::put_le32(fs.fds[s0].peer[..],4,st.creds.user.effective);
            knix_darwin_fs::put_le32(fs.fds[s0].peer[..],8,st.creds.group.effective);
        }
        fs.fds[s1].peer = fs.fds[s0].peer;
        var out: u8[8] = [0; 8];
        knix_darwin_fs::put_le32(out[..], 0, s0 as u64);
        knix_darwin_fs::put_le32(out[..], 4, s1 as u64);
        let _ = knix_darwin_rt::knix_darwin_write_mem(a3, out[0], 8);
        return 0;
    }
    if nr == 198 { return do_socket(fs, a0, a1, a2); }
    if nr == 200 {
        let fd = fd_arg(a0);
        if fd>=0 && fd<fs.fds.len && fs.fds[fd].sock_domain==knix_netlink::FAMILY {
            if a2<12 { return EINVAL; }
            if !guest_ptr_ok(a1,12) { return EFAULT; }
            var raw: u8[12] = [0;12];
            let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0],a1,12);
            if read_le16(raw[..],0)!=16 { return EINVAL; }
            return knix_netlink::bind(fs,fd,guest_pid(st) as u32,read_le32(raw[..],4),read_le32(raw[..],8));
        }
        return do_bind(fs, fd, a1, a2);
    }
    if nr == 201 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind != .Socket { return ENOTSOCK; }
        if fs.net.domains.count > 0 && fs.fds[fd].sock_domain != 1 { return EPERM; }
        return if knix_darwin_rt::sys_listen(fs.fds[fd].host_fd, a1 as i32) == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
    }
    if nr == 202 || nr == 242 {
        if nr == 242 && (a3 & ~0x80800) != 0 { return EINVAL; }
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind != .Socket { return ENOTSOCK; }
        let slot = knix_darwin_fs::alloc_fd(fs);
        if slot < 0 { return EMFILE; }
        var daddr: u8[128] = [0; 128];
        var dlen: u32 = 128;
        let cfd = knix_darwin_rt::sys_accept(fs.fds[fd].host_fd, daddr[0], dlen);
        if cfd < 0 { return knix_darwin_rt::last_linux_errno(); }
        let nonblock = nr == 242 && (a3&0x800) != 0;
        let flags: u64 = if nr == 242 { a3 } else { 0 };
        let status = pipe_status(cfd, true, flags);
        if status < 0 {
            let _ = knix_darwin_rt::sys_close(cfd);
            return status;
        }
        fs.fds[slot] = knix_darwin_fs::FdEntry {
            kind: .Socket, host_fd: cfd, cloexec: nr == 242 && (a3 & 0x80000) != 0,
            flags: if nonblock { 0x802 } else { 2 },
            sock_domain: fs.fds[fd].sock_domain, sock_type: fs.fds[fd].sock_type,
        };
        identify_peer(st,fs.fds[slot]);
        if a1 != 0 {
            let rc = copy_socket_address(fs,slot,daddr[..],dlen,a1,a2);
            if rc < 0 { let _ = do_close(fs,slot); return rc; }
        }
        return slot;
    }
    if nr == 203 {
        let fd = fd_arg(a0);
        let result = do_connect(fs,fd,a1,a2);
        if result == 0 && fs.fds[fd].kind == .Socket { identify_peer(st,fs.fds[fd]); }
        return result;
    }
    if nr == 206 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
        let n = min(a2, 1048576) as i64;
        var buf: u8[>..] = [];
        buf.resize(n, 0);
        if n > 0 { let _ = knix_darwin_rt::knix_darwin_read_mem(buf[0], a1, n as u64); }
        if fs.fds[fd].sock_domain == knix_netlink::FAMILY {
            let err = netlink_destination(a4,a5);
            if err != 0 { return err; }
            return knix_netlink::request(fs,fd,guest_pid(st) as u32,buf[..]);
        }
        if a4 == 0 && fs.fds[fd].local_pair && fs.fds[fd].sock_type == 1 && n > 0 {
            if (a3&~0x4040)!=0 { return -95; }
            let sent = knix_darwin_rt::sys_send(fs.fds[fd].host_fd,buf[0],n as u64,if (a3&64)!=0 { 128 } else { 0 });
            return if sent < 0 { knix_darwin_rt::last_linux_errno() } else { sent };
        }
        if fs.fds[fd].kind == .SshAgentProxy || a4 == 0 {
            return do_write_bytes(st, fs, fd, buf[..]);
        }
        if fs.fds[fd].kind != .Socket { return ENOTSOCK; }
        var daddr: u8[128] = [0; 128];
        var is_dns = false;
        let dlen = translate_and_check_sockaddr(fs, a4, a5, daddr[..], fs.fds[fd].sock_type == 2, false, is_dns);
        if dlen < 0 { return dlen; }
        if fs.net.pod.id.len > 0 && fs.fds[fd].socket_aux < 0 {
            let rc = pod_autobind(fs,fd);
            if rc < 0 { return rc; }
        }
        fs.fds[fd].sock_dns_peer = is_dns;
        let r = knix_darwin_rt::sys_sendto(fs.fds[fd].host_fd, buf[0], n as u64, 0, daddr[0], dlen as u32);
        return if r < 0 { knix_darwin_rt::last_linux_errno() } else { r };
    }
    if nr == 207 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
        let n = min(a2, 1048576) as i64;
        if n == 0 { return 0; }
        var buf: u8[>..] = [];
        buf.resize(n, 0);
        if fs.fds[fd].sock_domain == knix_netlink::FAMILY {
            if (a3&~0x42)!=0 { return -95; }
            let mode: i32 = if (a3&64)!=0 { 128 } else { 0 };
            let got = knix_darwin_rt::sys_recv(fs.fds[fd].host_fd,buf[0],n as u64,mode|((a3&2) as i32));
            if got < 0 { return knix_darwin_rt::last_linux_errno(); }
            if a4!=0 {
                let err = netlink_name(a4,a5,0,0);
                if err != 0 { return err; }
            }
            if got>0 && !knix_darwin_rt::checked_copyout(a1,buf[..got]) { return EFAULT; }
            return got;
        }
        if fs.fds[fd].local_pair && fs.fds[fd].sock_type == 1 {
            if (a3&~0x42)!=0 { return -95; }
            let mode: i32 = if (a3&64)!=0 { 128 } else { 0 };
            let got = knix_darwin_rt::sys_recv(fs.fds[fd].host_fd,buf[0],n as u64,mode|((a3&2) as i32));
            if got < 0 { return knix_darwin_rt::last_linux_errno(); }
            if got > 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(a1,buf[0],got as u64); }
            return got;
        }
        if fs.net.pod.id.len > 0 && a4 != 0 && fs.fds[fd].sock_type == 2 {
            if a5 == 0 { return EFAULT; }
            var addr: u8[128] = [0;128]; var alen: u32 = 128;
            let r = knix_darwin_rt::sys_recvfrom(fs.fds[fd].host_fd,buf[0],n as u64,0,addr[0],alen);
            if r < 0 { return knix_darwin_rt::last_linux_errno(); }
            var peer: u8[16] = [0;16];
            if alen > 128 || !knix_pod_net::peer(fs.net.pod,true,addr[..alen],peer[..]) { return EINVAL; }
            var cap: u8[4] = [0;4];
            let _ = knix_darwin_rt::knix_darwin_read_mem(cap[0],a5,4);
            let _ = knix_darwin_rt::knix_darwin_write_mem(a4,peer[0],min(read_le32(cap[..],0),16));
            knix_darwin_fs::put_le32(cap[..],0,16);
            let _ = knix_darwin_rt::knix_darwin_write_mem(a5,cap[0],4);
            if r > 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(a1,buf[0],r as u64); }
            return r;
        }
        let got = do_read_bytes(fs, files, fd, buf[..]);
        if got > 0 {
            if fs.fds[fd].kind == .Socket && fs.fds[fd].sock_dns_peer && fs.net.block_private {
                if knix_net_policy::dns_reply_has_blocked_ip(buf[..got], true) {
                    var ref_pkt: u8[512] = [0; 512];
                    let rlen = knix_net_policy::build_dns_refused_reply(buf[..got], ref_pkt[..]);
                    if rlen > 0 {
                        let out_n = min(rlen, n);
                        let _ = knix_darwin_rt::knix_darwin_write_mem(a1, ref_pkt[0], out_n as u64);
                        return out_n;
                    }
                }
            }
            let _ = knix_darwin_rt::knix_darwin_write_mem(a1, buf[0], got as u64);
        }
        return got;
    }
    if nr == 208 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind != .Socket { return ENOTSOCK; }
        if a1 == 1 && a2 == 16 {
            if packet_prefix(fs.fds[fd]) == 0 && fs.fds[fd].sock_domain != knix_netlink::FAMILY { return -95; }
            if a4 < 4 { return EINVAL; }
            if !guest_ptr_ok(a3,4) { return EFAULT; }
            var option: u8[4] = [0;4];
            let _ = knix_darwin_rt::knix_darwin_read_mem(option[0],a3,4);
            fs.fds[fd].passcred = read_le32(option[..],0) != 0;
            return 0;
        }
        if a1 == 1 && a2 == 2 && a4 >= 4 {
            var v: u8[4] = [0; 4];
            let _ = knix_darwin_rt::knix_darwin_read_mem(v[0], a3, 4);
            let _ = knix_darwin_rt::sys_setsockopt(fs.fds[fd].host_fd, knix_darwin_rt::D_SOL_SOCKET, knix_darwin_rt::D_SO_REUSEADDR, v[0], 4);
        }
        return 0;
    }
    if nr == 209 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind != .Socket { return ENOTSOCK; }
        if a1 == 1 && a2 == 17 {
            let peer = fs.fds[fd].peer;
            if !fs.fds[fd].local_pair || read_le32(peer[..],0)==0 { return -95; }
            if !guest_ptr_ok(a4,4) { return EFAULT; }
            var length: u8[4] = [0;4];
            let _ = knix_darwin_rt::knix_darwin_read_mem(length[0],a4,4);
            let size = min(12,read_le32(length[..],0) as i64);
            var cred: u8[12] = [0;12];
            let visible = st.pids.init == 0 || read_le32(peer[..],12) == (st.pids.init as u32) ||
                          read_le32(peer[..],16) == (st.pids.init as u32);
            let pid = knix_pid_ns::visible(st.pids,read_le32(peer[..],0) as i32);
            var uid = read_le32(peer[..],4);
            var gid = read_le32(peer[..],8);
            if fs.scope.depth != 0 {
                uid = if uid == st.mapped_user.uid { st.creds.user.real } else { knix_user_ns::OVERFLOW };
                gid = if gid == st.mapped_user.gid { st.creds.group.real } else { knix_user_ns::OVERFLOW };
            }
            knix_darwin_fs::put_le32(cred[..],0,if visible { pid as u64 } else { 0 });
            knix_darwin_fs::put_le32(cred[..],4,uid);
            knix_darwin_fs::put_le32(cred[..],8,gid);
            knix_darwin_fs::put_le32(length[..],0,size as u64);
            if !guest_ptr_ok(a3,size as u64) || !knix_darwin_rt::checked_copyout(a3,cred[..size]) ||
               !knix_darwin_rt::checked_copyout(a4,length[..]) { return EFAULT; }
            return 0;
        }
        if a1 == 1 && a2 == 4 && a3 != 0 {
            var z: u8[4] = [0; 4];
            let _ = knix_darwin_rt::knix_darwin_write_mem(a3, z[0], 4);
        }
        return 0;
    }
    if nr == 210 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind != .Socket { return ENOTSOCK; }
        if (a1 & 0xffffffff) > 2 { return EINVAL; }
        let e = fs.fds[fd];
        if knix_darwin_rt::sys_shutdown(e.host_fd,a1 as i32) == 0 { return 0; }
        let err = knix_darwin_rt::last_linux_errno();
        // Linux accepts shutdown on either end of a stream socketpair
        // even if the peer exited first. Preserve queued bytes for read.
        if err == ENOTCONN && e.local_pair && e.sock_domain == 1 && e.sock_type == 1 { return 0; }
        return err;
    }
    if nr == 204 || nr == 205 {
        let fd = fd_arg(a0);
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind != .Socket { return ENOTSOCK; }
        if fs.fds[fd].sock_domain == knix_netlink::FAMILY {
            if nr == 205 { return netlink_name(a1,a2,0,0); }
            return netlink_name(a1,a2,fs.fds[fd].nl_port,fs.fds[fd].nl_groups);
        }
        var daddr: u8[128] = [0; 128];
        var dlen: u32 = 128;
        let rc = if nr == 204 {
            knix_darwin_rt::sys_getsockname(fs.fds[fd].host_fd, daddr[0], dlen)
        } else {
            knix_darwin_rt::sys_getpeername(fs.fds[fd].host_fd, daddr[0], dlen)
        };
        if rc != 0 { return knix_darwin_rt::last_linux_errno(); }
        return copy_socket_address(fs,fd,daddr[..],dlen,a1,a2);
    }

    return ENOSYS;
}

fn run_darwin_with_loaded<Read>(exec_img: const LoadedImage&, has_preloaded: bool,
                                already_sandboxed: bool,
                                argv: u8[:][:], inputs: u8[:][:], ro_dirs: u8[:][:], rw_dirs: u8[:][:],
                                rw_dir: const u8[:], stdin_file: const u8[:],
                                has_inline_stdin: bool, inline_stdin: const u8[:],
                                scheduling: knix_limit_calls::SchedulingGrant,
                                identity: knix_identity_calls::IdentityGrant,
                                read: Read, env_vars: u8[:][:], initial_cwd: const u8[:],
                                exclusive: bool, net_cfg: knix_darwin_fs::NetConfig, elf_path: const u8[:] = "") -> i64 {
    if argv.len == 0 { return 126; }
    var st = GuestState {};
    defer { if st.vfork_notify >= 0 { let _ = knix_darwin_rt::sys_close(st.vfork_notify); } }
    st.threads.limit = knix_limit_calls::process_limit(scheduling);
    knix_darwin_threads::reset(st.threads,guest_pid(st));
    var fs = knix_darwin_fs::DarwinFs {};
    var files = knix_resources::VirtualFiles {};
    st.creds = knix_policy::launch_credentials(identity.identity);
    st.grants = knix_policy::GrantSet {
        stdout: true,
        stderr: true,
        output_limit: knix_limit_calls::output_bytes(scheduling),
        timeout_ms: knix_limit_calls::timeout_ms(scheduling, 5000),
    };
    fs.net = net_cfg;
    defer knix_darwin_fs::close_all_mounts(fs);

    var fbuf: u8[>..] = [];
    for i in inputs.len / 2 {
        let g = inputs[i * 2];
        let h = inputs[i * 2 + 1];
        if g.len == 0 || g[0] != 47 ||
           !read(h, knix_resources::remaining_bytes(files), fbuf) ||
           !knix_resources::add_file(files, g, fbuf) {
            report("invalid read-only file grant");
            return 126;
        }
    }

    for i in files.records.len {
        knix_ro_mounts::reserve_root_child(fs.root_reserved,knix_resources::file_path(files, knix_resources::FileId { i }));
    }
    var sb_ro: const u8[:][>..] = [];
    var sb_rw: const u8[:][>..] = [];
    for i in ro_dirs.len / 2 {
        if !knix_darwin_fs::add_mount(fs, ro_dirs[i * 2], ro_dirs[i * 2 + 1], true) {
            report("invalid read-only directory mount");
            return 126;
        }
        sb_ro.push(ro_dirs[i * 2 + 1]);
    }
    if rw_dir.len != 0 {
        if !knix_darwin_fs::add_mount(fs, "/work", rw_dir, false) {
            report("invalid writable workspace mount");
            return 126;
        }
        sb_rw.push(rw_dir);
    }
    let runtime_guest = str("/run/user/",identity.identity.uid);
    for i in rw_dirs.len / 2 {
        if rw_dirs[i*2] == runtime_guest[..] { fs.runtime_mount = fs.mount_count; }
        if !knix_darwin_fs::add_mount(fs, rw_dirs[i * 2], rw_dirs[i * 2 + 1], false) {
            report("invalid writable directory mount");
            return 126;
        }
        sb_rw.push(rw_dirs[i * 2 + 1]);
    }
    if fs.runtime_mount >= 0 && st.creds.user.real != 0 {
        let table = knix_darwin_rt::sys_mmap(0,PEER_TABLE_BYTES,knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE,
            knix_darwin_rt::MAP_SHARED | knix_darwin_rt::MAP_ANON,-1,0);
        if table == knix_darwin_rt::MAP_FAILED { return 126; }
        st.peer_table = table;
        publish_peer(st,fs);
    }
    defer { if st.peer_table != 0 { let _ = knix_darwin_rt::sys_munmap(st.peer_table,PEER_TABLE_BYTES); } }
    if (rw_dir.len != 0 || rw_dirs.len != 0) && !knix_darwin_fs::lock_first_rw(fs, exclusive) {
        report("workspace busy or locking unavailable");
        return 126;
    }

    if initial_cwd.len == 0 {
        knix_darwin_fs::fstr_set(fs.cwd, "/");
    } else {
        var ncwd: u8[>..] = [];
        if !knix_darwin_fs::normalize_guest_path("/", initial_cwd, ncwd) {
            report("invalid initial working directory");
            return 126;
        }
        knix_darwin_fs::fstr_set(fs.cwd, ncwd[..]);
    }

    var stdin_data: u8[>..] = [];
    var has_stdin = false;
    if has_inline_stdin {
        stdin_data.append(inline_stdin);
        has_stdin = true;
    } else if stdin_file.len != 0 {
        if !read(stdin_file, knix_resources::MAX_FILE_BYTES, stdin_data) {
            report("invalid stdin file grant");
            return 126;
        }
        has_stdin = true;
    }
    knix_darwin_fs::init_stdio(fs, has_stdin, stdin_data[..], st.grants.output_limit);
    knix_darwin_fs::set_executable(fs,argv[0]);
    knix_darwin_threads::exec_name(st.threads,knix_darwin_fs::fstr_view(fs.exe_path));

    var local_img = LoadedImage {};
    if !has_preloaded {
        var image: u8[>..] = [];
        defer knix_darwin_program::release(image);
        let loaded = knix_darwin_program::read_program(if elf_path.len > 0 { elf_path } else { argv[0] },image);
        if loaded < 0 { return 126; }
        if loaded == 0 {
            if elf_path.len > 0 || !knix_darwin_fs::read_mount_whole_file(fs, argv[0], PROGRAM_LIMIT, image) {
                report("cannot read ELF image");
                return 126;
            }
        }
        if !load_owned_elf(image, local_img) {
            if local_img.fixed_ifunc {
                report("unsupported static AArch64 ET_EXEC with R_AARCH64_IRELATIVE at a different load address");
            } else { report("invalid or forbidden AArch64 ELF image"); }
            return 126;
        }
    }
    let active_img: const LoadedImage& = if has_preloaded { exec_img } else { local_img };

    var interp_img = LoadedImage {};
    var entry_pc = active_img.entry;
    var interp_base: u64 = 0;
    if active_img.interp_path.len > 0 {
        var interp_bytes: u8[>..] = [];
        let ventry, vstat = knix_resources::resolve_path(files, knix_resources::DirectoryId {}, active_img.interp_path[..]);
        if vstat == .Found && ventry.kind == .File {
            let isz = knix_resources::file_size(files, knix_resources::FileId { ventry.resource });
            interp_bytes.append(knix_resources::file_bytes(files, knix_resources::FileId { ventry.resource }, 0, isz));
        } else if !knix_darwin_fs::read_mount_whole_file(fs, active_img.interp_path[..],
                                                         knix_execution::MAX_IMAGE_BYTES as i64, interp_bytes) {
            report("missing ELF interpreter");
            return 126;
        }
        if !load_owned_elf(interp_bytes, interp_img) {
            report("invalid or forbidden AArch64 ELF interpreter");
            return 126;
        }
        entry_pc = interp_img.entry;
        interp_base = interp_img.load_bias;
    }

    // Reserve address space only. Physical pages are populated on first
    // access and discarded when brk retreats across page boundaries.
    let heap_limit_bytes = if scheduling.mem_limit_mb == 0 {
        max(knix_execution::DEFAULT_ARENA_BYTES,knix_darwin_rt::host_counter("hw.memsize"))
    } else { knix_limit_calls::arena_bytes(scheduling) };
    let heap_raw = knix_darwin_rt::sys_mmap(0, heap_limit_bytes, knix_darwin_rt::PROT_NONE,
        knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON, -1, 0);
    if heap_raw == knix_darwin_rt::MAP_FAILED { report("cannot reserve guest heap"); return 125; }

    let stack_raw = knix_darwin_rt::sys_mmap(0, GUEST_STACK_SIZE,
        knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE,
        knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON, -1, 0);
    let alt_raw = knix_darwin_rt::sys_mmap(0, ALT_STACK_SIZE,
        knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE,
        knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON, -1, 0);
    if stack_raw == knix_darwin_rt::MAP_FAILED || alt_raw == knix_darwin_rt::MAP_FAILED {
        report("cannot allocate guest stack");
        return 125;
    }

    var final_env: const u8[:][>..] = [];
    for ev in env_vars { final_env.push(ev); }
    if fs.net.ssh_agent_enabled && fs.net.mode == .Online {
        final_env.push("SSH_AUTH_SOCK=/run/krun-agent/ssh-agent.sock");
    }
    let guest_sp = build_initial_stack(stack_raw + GUEST_STACK_SIZE, argv, final_env[..],
                                       active_img, interp_base, st.creds);

    if !already_sandboxed {
        let net_mode_i: i32 = if fs.net.mode == .Online { 2 } else if fs.net.mode == .Loopback { 1 } else { 0 };
        let ssh_sock_sb: const u8[:] = if fs.net.ssh_agent_enabled && fs.net.mode == .Online {
            knix_darwin_fs::fstr_view(fs.net.ssh_agent_endpoint)
        } else { "" };
        var pod_dir: u8[>..] = [];
        if fs.net.pod.id.len > 0 { pod_dir.append(knix_pod_net::directory(fs.net.pod)); }
        let ipc: const u8[:] = if fs.runtime_mount < 0 { "" } else { knix_darwin_fs::fstr_view(fs.mounts[fs.runtime_mount].host_root) };
        if !knix_darwin_rt::apply_seatbelt(sb_ro[..], sb_rw[..], net_mode_i, ssh_sock_sb, pod_dir[..], ipc, fs.net.block_private) {
            report("failed to apply macOS Seatbelt sandbox");
            return 125;
        }
    }

    if !knix_darwin_rt::install_signal_gates(alt_raw, ALT_STACK_SIZE) {
        report("failed to install macOS signal gates");
        return 125;
    }

    let now_ms = knix_darwin_rt::monotonic_ms();
    st.deadline_ms = if st.grants.timeout_ms > 0 && now_ms > 0 { now_ms + st.grants.timeout_ms } else { 0 };
    st.family = knix_darwin_rt::sys_mmap(0,(PID_LIMIT*SIGNAL_SLOTS) as u64,knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE,
        knix_darwin_rt::MAP_SHARED | knix_darwin_rt::MAP_ANON,-1,0);
    if st.family == knix_darwin_rt::MAP_FAILED { return 125; }
    st.inbox = register_member(st, knix_darwin_rt::sys_getpid());
    if st.inbox == 0 { return 125; }
    if st.grants.timeout_ms > 0 {
        let alarm_secs = ((st.grants.timeout_ms + 999) / 1000) as u32;
        if alarm_secs > 0 { let _ = knix_darwin_rt::sys_alarm(alarm_secs + 1); }
    }

    var regs = knix_darwin_rt::DarwinRegs { sp: guest_sp, pc: entry_pc, tpidr: 0, nzcv: 0 };
    defer {
        knix_darwin_text::drop_segments(regs,st.segments,0,0xffffffffffffffff);
        knix_darwin_text::drop_libraries(regs,0,0xffffffffffffffff);
    }
    replace_image(st,active_img,interp_img,stack_raw,heap_raw,heap_limit_bytes);
    knix_wide::bind(regs,active_img.wide);
    st.text_start = active_img.text_start;
    st.text_end = active_img.text_end;
    knix_darwin_text::set_code_tails(regs,active_img.tail,interp_img.tail);
    while !st.exited {
        let trap = if st.threads.slots[st.threads.current].polling { 1 } else { knix_darwin_rt::knix_darwin_resume(regs) };
        if trap == 1 {
            let clock = regs.x[8] == 113;
            let ret = dispatch_syscall(st, fs, files, regs);
            if !st.threads.slots[st.threads.current].polling {
                regs.x[0] = ret as! u64;
                if !st.exited { alarm_delivery(st,regs); }
            }
            if !st.exited && !knix_darwin_threads::schedule(st.threads,regs,st.deadline_ms,clock && ret == 0) { return 124; }
        } else if trap == 5 {
            return 128 + 5;
        } else if trap >= 100 {
            return 128 + (trap - 100);
        } else {
            return 125;
        }
    }
    return st.exit_code;
}

fn run_darwin<Read>(argv: u8[:][:], inputs: u8[:][:], ro_dirs: u8[:][:], rw_dirs: u8[:][:],
                    rw_dir: const u8[:], stdin_file: const u8[:],
                    scheduling: knix_limit_calls::SchedulingGrant,
                    identity: knix_identity_calls::IdentityGrant,
                    read: Read, env_vars: u8[:][:], initial_cwd: const u8[:],
                    exclusive: bool, net_cfg: knix_darwin_fs::NetConfig, elf_path: const u8[:] = "") -> i64 {
    var empty_img = LoadedImage {};
    return run_darwin_with_loaded(empty_img, false, false, argv, inputs, ro_dirs, rw_dirs, rw_dir,
                                  stdin_file, false, "", scheduling, identity, read, env_vars,
                                  initial_cwd, exclusive, net_cfg, elf_path);
}

fn darwin_read_exact(fd: i32, buf: u8[:]) -> bool {
    var off: i64 = 0;
    while off < buf.len {
        let n = knix_darwin_rt::sys_read(fd, buf[off], (buf.len - off) as u64);
        if n <= 0 {
            if n < 0 && knix_darwin_rt::knix_darwin_errno() == 4 { continue; }
            return false;
        }
        off += n;
    }
    return true;
}

fn darwin_write_all(fd: i32, buf: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < buf.len {
        let n = knix_darwin_rt::sys_write(fd, buf[off], (buf.len - off) as u64);
        if n <= 0 {
            if n < 0 && knix_darwin_rt::knix_darwin_errno() == 4 { continue; }
            return false;
        }
        off += n;
    }
    return true;
}

fn darwin_stat_path(path: const u8[:], st: knix_darwin_rt::DarwinStat&) -> bool {
    if path.len == 0 || path.len >= 4096 { return false; }
    var cpath: u8[>..] = [];
    cpath.append(path);
    cpath.push(0);
    return knix_darwin_rt::sys_fstatat(knix_darwin_rt::AT_FDCWD, cpath[0], st, 0) == 0;
}

fn build_worker_sandbox_key(payload: const u8[:], req: const knix_worker_proto::WorkerRequest&, out: u8[>..]&) {
    out.clear();
    out.push(req.net_mode);
    out.push(0);
    if (req.flags & knix_worker_proto::FLAG_SSH_ENABLED) != 0 {
        out.append(knix_worker_proto::view(payload, req.ssh_endpoint));
    }
    out.push(0);
    for i in req.ro_dirs.len / 2 {
        out.append(knix_worker_proto::view(payload, req.ro_dirs[i * 2 + 1]));
        out.push(0);
    }
    out.push(1);
    let runtime_guest = str("/run/user/",req.uid);
    for i in req.rw_dirs.len / 2 {
        out.push(if knix_worker_proto::view(payload,req.rw_dirs[i*2]) == runtime_guest[..] { 1 } else { 0 });
        out.append(knix_worker_proto::view(payload, req.rw_dirs[i * 2 + 1]));
        out.push(0);
    }
}

// Persistent pre-fork warm worker with verified W^X RX image cache keyed by (path, dev, ino, size, mtime).
// When FLAG_SEAL_WORKER is set, the worker applies Seatbelt ONCE to itself and every forked child inherits
// the exact kernel MAC sandbox in 0 ms; any ELF or sandbox-profile change returns EXIT_RESPAWN_NEEDED (-2) fail-closed.
fn run_darwin_worker<Read, Resolve>(read: Read, resolve: Resolve) -> i64 {
    var cached_img = LoadedImage {};
    var cached_valid = false;
    var cached_path: u8[>..] = [];
    var cached_dev: i32 = 0;
    var cached_ino: u64 = 0;
    var cached_size: i64 = 0;
    var cached_mtime_s: i64 = 0;
    var cached_mtime_ns: i64 = 0;
    var worker_sealed = false;
    var sealed_key: u8[>..] = [];
    var req_sb_key: u8[>..] = [];
    defer unmap_loaded_image(cached_img);

    if !darwin_write_all(1, "KNIXW1\n") { return 1; }

    var hdr: u8[4] = [0; 4];
    var payload: u8[>..] = [];
    var req = knix_worker_proto::WorkerRequest {};
    var resp: u8[>..] = [];
    var out_buf: u8[>..] = [];
    var err_buf: u8[>..] = [];
    var chunk: u8[16384] = [0; 16384];

    loop {
        if !darwin_read_exact(0, hdr[..]) { return 0; }
        var hp: i64 = 0;
        let plen, hok = knix_worker_proto::read_be32(hdr[..], hp);
        if !hok || (plen as i64) <= 0 || (plen as i64) > knix_worker_proto::MAX_FRAME_BYTES { return 1; }
        payload.resize(plen as i64, 0);
        if !darwin_read_exact(0, payload[..]) { return 0; }
        if !knix_worker_proto::decode_request(payload[..], req) {
            knix_worker_proto::encode_response(126, "", "knix: malformed worker request\n", resp);
            if !darwin_write_all(1, resp[..]) { return 1; }
            continue;
        }

        var argv_s: u8[:][>..] = [];
        for sp in req.argv { argv_s.push(payload[sp.off..(sp.off + sp.len)]); }
        var env_s: u8[:][>..] = [];
        for sp in req.env { env_s.push(payload[sp.off..(sp.off + sp.len)]); }
        var ro_s: u8[:][>..] = [];
        for sp in req.ro_dirs { ro_s.push(payload[sp.off..(sp.off + sp.len)]); }
        var rw_s: u8[:][>..] = [];
        for sp in req.rw_dirs { rw_s.push(payload[sp.off..(sp.off + sp.len)]); }
        var empty_in: u8[:][0] = [];

        let elf_sp = if req.elf_path.len > 0 { req.elf_path } else { req.argv[0] };
        let elf_view = payload[elf_sp.off..(elf_sp.off + elf_sp.len)];

        // Check / populate verified RX image cache for static host ELFs.
        var use_cached = false;
        var st_buf = knix_darwin_rt::DarwinStat {};
        if darwin_stat_path(elf_view, st_buf) {
            if cached_valid && cached_path[..] == elf_view &&
               cached_dev == st_buf.dev && cached_ino == st_buf.ino &&
               cached_size == st_buf.size && cached_mtime_s == st_buf.mtime_sec &&
               cached_mtime_ns == st_buf.mtime_nsec {
                use_cached = true;
            } else if worker_sealed {
                // Sealed worker cannot reload a new/modified ELF outside its Seatbelt profile; fail closed to respawn.
                knix_worker_proto::encode_response(knix_worker_proto::EXIT_RESPAWN_NEEDED, "", "", resp);
                if !darwin_write_all(1, resp[..]) { return 1; }
                continue;
            } else {
                var img_bytes: u8[>..] = [];
                defer knix_darwin_program::release(img_bytes);
                if knix_darwin_program::read_program(elf_view,img_bytes) == 1 {
                    var fresh = LoadedImage {};
                    if load_owned_elf(img_bytes, fresh) {
                        if fresh.interp_path.len == 0 {
                            unmap_loaded_image(cached_img);
                            cached_img.wide = fresh.wide;
                            cached_img.tail = fresh.tail;
                            cached_img.text_start = fresh.text_start;
                            cached_img.text_end = fresh.text_end;
                            cached_img.entry = fresh.entry;
                            cached_img.load_bias = fresh.load_bias;
                            cached_img.phdr_va = fresh.phdr_va;
                            cached_img.phent = fresh.phent;
                            cached_img.phnum = fresh.phnum;
                            cached_img.brk_start = fresh.brk_start;
                            cached_img.stub_va = fresh.stub_va;
                            cached_img.reserve_base = fresh.reserve_base;
                            cached_img.reserve_len = fresh.reserve_len;
                            cached_img.interp_path.clear();
                            cached_valid = true;
                            cached_path.clear();
                            cached_path.append(elf_view);
                            cached_dev = st_buf.dev;
                            cached_ino = st_buf.ino;
                            cached_size = st_buf.size;
                            cached_mtime_s = st_buf.mtime_sec;
                            cached_mtime_ns = st_buf.mtime_nsec;
                            use_cached = true;
                        } else {
                            unmap_loaded_image(fresh);
                        }
                    }
                }
            }
        } else if worker_sealed {
            knix_worker_proto::encode_response(knix_worker_proto::EXIT_RESPAWN_NEEDED, "", "", resp);
            if !darwin_write_all(1, resp[..]) { return 1; }
            continue;
        }

        var domains = knix_darwin_domains::Snapshot {};
        if req.net_mode == 2 && (req.allow_csv.len > 0 || req.deny_csv.len > 0) {
            // Resolve before sealing and fork. A sealed worker cannot access the host resolver.
            if worker_sealed {
                knix_worker_proto::encode_response(knix_worker_proto::EXIT_RESPAWN_NEEDED, "", "", resp);
                if !darwin_write_all(1, resp[..]) { return 1; }
                continue;
            }
            if !knix_darwin_domains::prepare(domains, knix_worker_proto::view(payload[..],req.allow_csv),
                    knix_worker_proto::view(payload[..],req.deny_csv), (req.flags & knix_worker_proto::FLAG_BLOCK_PRIVATE) != 0, resolve) {
                knix_worker_proto::encode_response(126, "", "knix: domain policy requires resolvable, permitted exact names\n", resp);
                if !darwin_write_all(1, resp[..]) { return 1; }
                continue;
            }
        }
        // Fail-closed Seatbelt inheritance: if worker is sealed, require exact sandbox profile match!
        build_worker_sandbox_key(payload[..], req, req_sb_key);
        if worker_sealed {
            if req_sb_key[..] != sealed_key[..] {
                knix_worker_proto::encode_response(knix_worker_proto::EXIT_RESPAWN_NEEDED, "", "", resp);
                if !darwin_write_all(1, resp[..]) { return 1; }
                continue;
            }
        } else if use_cached && (req.flags & knix_worker_proto::FLAG_SEAL_WORKER) != 0 {
            var sb_ro: const u8[:][>..] = [];
            var sb_rw: const u8[:][>..] = [];
            for i in ro_s.len / 2 { sb_ro.push(ro_s[i * 2 + 1]); }
            for i in rw_s.len / 2 { sb_rw.push(rw_s[i * 2 + 1]); }
            let nm: i32 = req.net_mode as i32;
            let ssh_ep: const u8[:] = if (req.flags & knix_worker_proto::FLAG_SSH_ENABLED) != 0 && nm == 2 {
                knix_worker_proto::view(payload[..], req.ssh_endpoint)
            } else { "" };
            let runtime_guest = str("/run/user/",req.uid);
            var ipc: u8[>..] = [];
            for i in rw_s.len / 2 {
                if rw_s[2*i] == runtime_guest[..] { ipc.append(rw_s[2*i+1]); }
            }
            let blk_priv = (req.flags & knix_worker_proto::FLAG_BLOCK_PRIVATE) != 0;
            if !knix_darwin_rt::apply_seatbelt(sb_ro[..], sb_rw[..], nm, ssh_ep, "", ipc[..], blk_priv) {
                knix_worker_proto::encode_response(125, "", "knix: worker seatbelt failed\n", resp);
                if !darwin_write_all(1, resp[..]) { return 1; }
                continue;
            }
            worker_sealed = true;
            sealed_key.clear();
            sealed_key.append(req_sb_key[..]);
        }

        var out_p: i32[2] = [-1, -1];
        var err_p: i32[2] = [-1, -1];
        if knix_darwin_rt::sys_pipe(out_p) != 0 || knix_darwin_rt::sys_pipe(err_p) != 0 {
            if out_p[0] >= 0 { let _ = knix_darwin_rt::sys_close(out_p[0]); let _ = knix_darwin_rt::sys_close(out_p[1]); }
            if err_p[0] >= 0 { let _ = knix_darwin_rt::sys_close(err_p[0]); let _ = knix_darwin_rt::sys_close(err_p[1]); }
            knix_worker_proto::encode_response(125, "", "knix: worker pipe failed\n", resp);
            if !darwin_write_all(1, resp[..]) { return 1; }
            continue;
        }

        let pid = knix_darwin_rt::sys_fork();
        if pid < 0 {
            let _ = knix_darwin_rt::sys_close(out_p[0]); let _ = knix_darwin_rt::sys_close(out_p[1]);
            let _ = knix_darwin_rt::sys_close(err_p[0]); let _ = knix_darwin_rt::sys_close(err_p[1]);
            knix_worker_proto::encode_response(125, "", "knix: worker fork failed\n", resp);
            if !darwin_write_all(1, resp[..]) { return 1; }
            continue;
        }
        if pid == 0 {
            let _ = knix_darwin_rt::sys_close(out_p[0]);
            let _ = knix_darwin_rt::sys_close(err_p[0]);
            let _ = knix_darwin_rt::sys_dup2(out_p[1], 1);
            let _ = knix_darwin_rt::sys_dup2(err_p[1], 2);
            let _ = knix_darwin_rt::sys_close(out_p[1]);
            let _ = knix_darwin_rt::sys_close(err_p[1]);
            let _ = knix_darwin_rt::sys_close(0);

            var sched = knix_limit_calls::SchedulingGrant {
                mem_limit_mb: req.mem_limit_mb,
                max_procs: req.max_procs,
                timeout_ms: req.timeout_ms,
                output_limit_mb: req.output_limit_mb,
                unbounded_timeout: req.timeout_ms == 0,
            };
            var ident = knix_identity_calls::IdentityGrant {};
            ident.identity.uid = req.uid;
            ident.identity.gid = req.gid;
            var ncfg = knix_darwin_fs::NetConfig {
                domains: domains,
                block_private: (req.flags & knix_worker_proto::FLAG_BLOCK_PRIVATE) != 0,
            };
            if req.net_mode == 1 { ncfg.mode = .Loopback; }
            else if req.net_mode == 2 { ncfg.mode = .Online; }
            else { ncfg.mode = .Offline; }
            if req.hostname.len > 0 { ncfg.pod.hostname = knix_worker_proto::view(payload[..], req.hostname); }
            if (req.flags & knix_worker_proto::FLAG_SSH_ENABLED) != 0 && req.ssh_endpoint.len > 0 {
                knix_darwin_fs::fstr_set(ncfg.ssh_agent_endpoint, knix_worker_proto::view(payload[..], req.ssh_endpoint));
                ncfg.ssh_agent_enabled = true;
            }
            let has_in = (req.flags & knix_worker_proto::FLAG_HAS_STDIN) != 0;
            let in_view = knix_worker_proto::view(payload[..], req.stdin_bytes);
            let cwd_view = knix_worker_proto::view(payload[..], req.cwd);
            let excl = (req.flags & knix_worker_proto::FLAG_EXCLUSIVE) != 0;
            let rc = run_darwin_with_loaded(cached_img, use_cached, worker_sealed, argv_s[..], empty_in[..],
                                            ro_s[..], rw_s[..], "", "", has_in, in_view,
                                            sched, ident, read, env_s[..], cwd_view, excl, ncfg, elf_view);
            knix_darwin_rt::sys_fast_exit((rc & 255) as i32);
        }

        let _ = knix_darwin_rt::sys_close(out_p[1]);
        let _ = knix_darwin_rt::sys_close(err_p[1]);
        out_buf.clear();
        err_buf.clear();
        let out_cap: i64 = if req.output_limit_mb > 0 { (req.output_limit_mb as i64) * 1024 * 1024 } else { 4 * 1024 * 1024 };
        var ofd = out_p[0];
        var efd = err_p[0];
        while ofd >= 0 || efd >= 0 {
            var pfds: knix_darwin_rt::DarwinPollFd[2] = [knix_darwin_rt::DarwinPollFd {}, knix_darwin_rt::DarwinPollFd {}];
            var nfds: u32 = 0;
            var oi: i32 = -1;
            var ei: i32 = -1;
            if ofd >= 0 { oi = nfds as i32; pfds[nfds as i64] = knix_darwin_rt::DarwinPollFd { fd: ofd, events: 1, revents: 0 }; nfds += 1; }
            if efd >= 0 { ei = nfds as i32; pfds[nfds as i64] = knix_darwin_rt::DarwinPollFd { fd: efd, events: 1, revents: 0 }; nfds += 1; }
            let pr = knix_darwin_rt::sys_poll(pfds[0], nfds, -1);
            if pr < 0 {
                if knix_darwin_rt::knix_darwin_errno() == 4 { continue; }
                break;
            }
            if oi >= 0 && pfds[oi as i64].revents != 0 {
                let n = knix_darwin_rt::sys_read(ofd, chunk[0], chunk.len as u64);
                if n > 0 {
                    let take = if out_buf.len + n <= out_cap { n } else { out_cap - out_buf.len };
                    if take > 0 { out_buf.append(chunk[..take]); }
                } else if n == 0 || knix_darwin_rt::knix_darwin_errno() != 4 {
                    let _ = knix_darwin_rt::sys_close(ofd);
                    ofd = -1;
                }
            }
            if ei >= 0 && pfds[ei as i64].revents != 0 {
                let n = knix_darwin_rt::sys_read(efd, chunk[0], chunk.len as u64);
                if n > 0 {
                    let take = if err_buf.len + n <= out_cap { n } else { out_cap - err_buf.len };
                    if take > 0 { err_buf.append(chunk[..take]); }
                } else if n == 0 || knix_darwin_rt::knix_darwin_errno() != 4 {
                    let _ = knix_darwin_rt::sys_close(efd);
                    efd = -1;
                }
            }
        }
        if ofd >= 0 { let _ = knix_darwin_rt::sys_close(ofd); }
        if efd >= 0 { let _ = knix_darwin_rt::sys_close(efd); }
        var wstatus: i32 = 0;
        while knix_darwin_rt::sys_waitpid(pid, wstatus, 0) < 0 {
            if knix_darwin_rt::knix_darwin_errno() != 4 { break; }
        }
        let code: i32 = if (wstatus & 127) == 0 { (wstatus >> 8) & 255 } else { 128 + (wstatus & 127) };
        knix_worker_proto::encode_response(code, out_buf[..], err_buf[..], resp);
        if !darwin_write_all(1, resp[..]) { return 1; }
    }
    return 0;
}
