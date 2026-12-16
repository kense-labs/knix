import application.pod_net;
import application.worker_proto;
import application.darwin_program;
import std;
import os;
import application.darwin_fs;
import application.identity_calls;
import application.resource_limit_calls;
import domain.execution.address_space;
import domain.policy.credentials;
import domain.policy.grants;
import domain.policy.net_policy;
import domain.policy.ssh_agent;
import domain.resources.virtual_files;
import domain.resources.ro_mounts;
import platform.darwin_runtime;
import shim.aarch64.user_mode;
import shim.elf64;

namespace knix_darwin_run;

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

root struct LoadedImage {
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

// Reserve a 64 KiB-aligned high-VA region via XNU mmap, map all PT_LOAD segments,
// validate & patch every executable segment with `knix_arm64_user::validate_and_patch_segment`,
// enforce strict W^X, and invalidate icache.
fn load_elf_into_process(image: const u8[:], out: LoadedImage&) -> bool {
    out.entry = 0; out.load_bias = 0; out.phdr_va = 0; out.phent = 56; out.phnum = 0; out.brk_start = 0; out.stub_va = 0;
    out.interp_path.clear();
    if image.len < 64 || image[..4] != "\x7fELF" { return false; }
    if image[4] != 2 || image[5] != 1 { return false; } // ELF64 LE
    let etype = read_le16(image, 16);
    let machine = read_le16(image, 18);
    if (etype != 2 && etype != 3) || machine != knix_elf::AARCH64 { return false; }
    let e_entry = read_le64(image, 24);
    let e_phoff = read_le64(image, 32);
    let e_phentsize = read_le16(image, 54) as u64;
    let e_phnum = read_le16(image, 56) as i64;
    if e_phentsize != 56 || e_phnum <= 0 || e_phnum > 128 { return false; }
    if e_phoff + (e_phnum as u64) * 56 > (image.len as u64) { return false; }

    var min_vaddr: u64 = 0xffffffffffffffff;
    var max_vaddr: u64 = 0;
    var load_count: i64 = 0;
    for i in e_phnum {
        let ph = (e_phoff as i64) + i * 56;
        let ptype = read_le32(image, ph);
        if ptype == 3 { // PT_INTERP
            let off = read_le64(image, ph + 8) as i64;
            let sz = read_le64(image, ph + 32) as i64;
            if sz <= 1 || off < 0 || off + sz > image.len || image[off + sz - 1] != 0 { return false; }
            out.interp_path.clear();
            out.interp_path.append(image[off..(off + sz - 1)]);
        }
        if ptype != 1 { continue; } // PT_LOAD
        let vaddr = read_le64(image, ph + 16);
        let filesz = read_le64(image, ph + 32);
        let memsz = read_le64(image, ph + 40);
        let off = read_le64(image, ph + 8);
        if filesz > memsz || off + filesz > (image.len as u64) { return false; }
        let lo = align_down(vaddr, ALIGN64K);
        let hi = align_up(vaddr + memsz, PAGE_SIZE);
        if lo < min_vaddr { min_vaddr = lo; }
        if hi > max_vaddr { max_vaddr = hi; }
        load_count += 1;
    }
    if load_count == 0 || max_vaddr <= min_vaddr { return false; }

    // Reserve [stub 64K][image span] + 64K alignment slack.
    let span = align_up(max_vaddr - min_vaddr, ALIGN64K);
    let total_reserve = span + ALIGN64K * 2;
    let raw = knix_darwin_rt::sys_mmap(0, total_reserve, knix_darwin_rt::PROT_NONE,
        knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON, -1, 0);
    if raw == knix_darwin_rt::MAP_FAILED { return false; }
    let stub_va = align_up(raw, ALIGN64K);
    let base_va = stub_va + ALIGN64K;
    let load_bias = base_va - min_vaddr;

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
        // Reject W+X segments (strict W^X).
        if (pflags & 2) != 0 && (pflags & 1) != 0 { return false; }

        let target_va = vaddr + load_bias;
        let map_start = align_down(target_va, PAGE_SIZE);
        let map_end = align_up(target_va + memsz, PAGE_SIZE);
        let map_len = map_end - map_start;

        // Check if this page range overlaps an earlier segment (4 KiB-aligned ELFs on 16 KiB host).
        var already_mapped = false;
        for k in seg_starts.len {
            let s0 = seg_starts[k];
            let s1 = s0 + seg_lens[k];
            if map_start < s1 && s0 < map_end {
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

    // Validate & patch all executable segments, then enforce final protections.
    var code_buf: u8[>..] = [];
    for k in seg_starts.len {
        let va = seg_starts[k];
        let len = seg_lens[k];
        let prot = seg_prots[k];
        if (prot & knix_darwin_rt::PROT_EXEC) != 0 {
            code_buf.resize(len as i64, 0);
            let _ = knix_darwin_rt::knix_darwin_read_mem(code_buf[0], va, len);
            let _, ok = knix_arm64_user::validate_and_patch_segment(code_buf[..], va, stub_va);
            if !ok { return false; }
            let _ = knix_darwin_rt::knix_darwin_write_mem(va, code_buf[0], len);
        }
        if knix_darwin_rt::sys_mprotect(va, len, prot) != 0 { return false; }
        if (prot & knix_darwin_rt::PROT_EXEC) != 0 {
            knix_darwin_rt::sys_icache_invalidate(va, len);
        }
    }

    out.entry = e_entry + load_bias;
    out.load_bias = load_bias;
    out.phent = e_phentsize;
    out.phnum = e_phnum as u64;
    out.brk_start = align_up(max_vaddr + load_bias, PAGE_SIZE);
    out.stub_va = stub_va;
    out.reserve_base = raw;
    out.reserve_len = total_reserve;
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
        for i in st.segments.len {
            let s: const Segment& = st.segments[i];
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
        st.segments[empty] = Segment { id: st.last_segment, key: key,
            owner: knix_darwin_rt::sys_getpid(), base: addr, size: size };
        return st.last_segment;
    }
    for i in st.segments.len {
        let s: Segment& = st.segments[i];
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

struct SharedMapping {
    requested: u64 = 0,
    start: u64 = 0,
    end: u64 = 0,
}

// Linux standard signals use their guest numbers as indices. Slot zero
// records membership, and the mailbox is shared only by this fork family.
let SIGNAL_SLOTS: i64 = 32;
let PID_LIMIT: i64 = 100000;

struct Disposition {
    action: u8[32] = [0;32],
}

struct GuestState {
    family: u64 = 0,
    inbox: u64 = 0,
    dispositions: Disposition[SIGNAL_SLOTS] = [Disposition {};SIGNAL_SLOTS],
    alarm: Alarm = Alarm {},
    child_action: u8[32] = [0;32],
    child_pid: i32 = 0,
    child_status: i32 = 0,
    child_pending: bool = false,
    last_segment: i64 = 0,
    segments: Segment[32] = [Segment {};32],
    shared: SharedMapping[128] = [SharedMapping {};128],
    creds: knix_policy::Credentials = knix_policy::Credentials {},
    grants: knix_policy::GrantSet = knix_policy::GrantSet {},
    deadline_ms: i64 = 0,
    brk_base: u64 = 0,
    brk_cur: u64 = 0,
    brk_limit: u64 = 0,
    stub_va: u64 = 0,
    exited: bool = false,
    exit_code: i64 = 0,
    spawn_notify: i32 = -1,
    current: i64 = 0,
    active: i64 = 1,
    next_tid: i64 = 0,
    threads: Thread[32] = [Thread {};32],
}

struct Thread {
    blocked: u64 = 0,
    tid: i64 = 0,
    clear_addr: u64 = 0,
    waiting: u64 = 0,
    shared_wait: bool = false,
    expected: u64 = 0,
    deadline: i64 = 0,
    mask: u64 = 0xffffffff,
    context: knix_darwin_rt::DarwinRegs = knix_darwin_rt::DarwinRegs {},
}

fn wake_threads(st: GuestState&, addr: u64, count: i64, mask: u64) -> i64 {
    var n: i64 = 0;
    for i in st.threads.len {
        if n >= count { break; }
        if st.threads[i].waiting == addr && (st.threads[i].mask & mask) != 0 {
            st.threads[i].waiting = 0;
            n += 1;
        }
    }
    return n;
}

fn thread_clone(st: GuestState&, regs: const knix_darwin_rt::DarwinRegs&) -> i64 {
    let flags = regs.x[0];
    // Only threads sharing the address space, files, fs and signal handlers.
    if (flags & 0x10f00) != 0x10f00 || (flags & 0xfffffffffe80f0ff) != 0 { return EINVAL; }
    if regs.x[1] == 0 || (regs.x[1] & 15) != 0 { return EINVAL; }
    if (flags & 0x100000) != 0 && !guest_ptr_ok(regs.x[2],4) { return EFAULT; }
    if (flags & 0x1200000) != 0 && !guest_ptr_ok(regs.x[4],4) { return EFAULT; }
    for i in st.threads.len {
        if st.threads[i].tid != 0 { continue; }
        st.next_tid += 1;
        let t: Thread& = st.threads[i];
        t = Thread { blocked: st.threads[st.current].blocked, tid: st.next_tid, context: regs };
        t.context.x[0] = 0;
        t.context.sp = regs.x[1];
        if (flags & 0x80000) != 0 { t.context.tpidr = regs.x[3]; }
        if (flags & 0x200000) != 0 { t.clear_addr = regs.x[4]; }
        var raw: u8[4] = [0;4];
        knix_darwin_fs::put_le32(raw[..],0,t.tid as u64);
        if (flags & 0x100000) != 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(regs.x[2],raw[0],4); }
        if (flags & 0x1000000) != 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(regs.x[4],raw[0],4); }
        st.active += 1;
        return t.tid;
    }
    return EAGAIN;
}

// Cooperative Linux threads share one guest address space. Only a syscall
// boundary can hand the CPU to another guest stack and TLS context.
fn schedule(st: GuestState&, regs: knix_darwin_rt::DarwinRegs&) {
    st.threads[st.current].context = regs;
    loop {
        let now = knix_darwin_rt::monotonic_ms();
        if st.deadline_ms > 0 && now >= st.deadline_ms {
            st.exited = true;
            st.exit_code = 124;
            return;
        }
        for n in st.threads.len {
            let i = (st.current+1+n) % st.threads.len;
            let t: Thread& = st.threads[i];
            if t.tid == 0 { continue; }
            if t.waiting != 0 {
                // A process-shared musl semaphore is posted in another fork
                // worker. Recheck its word on each scheduler tick, even
                // when that worker has no local thread to wake here.
                var changed = false;
                if t.shared_wait {
                    var word: u8[4] = [0;4];
                    let _ = knix_darwin_rt::knix_darwin_read_mem(word[0],t.waiting,4);
                    changed = read_le32(word[..],0) != t.expected;
                }
                if !changed {
                    if t.deadline == 0 || now < t.deadline { continue; }
                    t.context.x[0] = (-110) as! u64;
                }
                t.waiting = 0;
            }
            st.current = i;
            regs = t.context;
            return;
        }
        var delay = knix_darwin_rt::DarwinTimespec { sec: 0, nsec: 1000000 };
        let _ = knix_darwin_rt::sys_nanosleep(delay,0);
    }
}

fn futex(st: GuestState&, addr: u64, op: u64, value: u64, timeout: u64, bits: u64) -> i64 {
    if !guest_ptr_ok(addr,4) { return EFAULT; }
    if (addr & 3) != 0 { return EINVAL; }
    let cmd = op & 127;
    let mask = if cmd == 9 || cmd == 10 { bits & 0xffffffff } else { 0xffffffff };
    if mask == 0 { return EINVAL; }
    if cmd == 1 || cmd == 10 { return wake_threads(st,addr,fd_arg(value),mask); }
    if cmd != 0 && cmd != 9 { return ENOSYS; }
    var word: u8[4] = [0;4];
    let _ = knix_darwin_rt::knix_darwin_read_mem(word[0],addr,4);
    if read_le32(word[..],0) != (value & 0xffffffff) { return EAGAIN; }
    var end: i64 = 0;
    if timeout != 0 {
        if !guest_ptr_ok(timeout,16) { return EFAULT; }
        var raw: u8[16] = [0;16];
        let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0],timeout,16);
        let sec = read_le64(raw[..],0) as! i64;
        let ns = read_le64(raw[..],8) as! i64;
        if sec < 0 || ns < 0 || ns >= 1000000000 { return EINVAL; }
        let now = knix_darwin_rt::monotonic_ms();
        end = min(sec,9000000000000000)*1000 + (ns+999999)/1000000;
        if cmd == 0 { end += now; }
        else if (op & 256) != 0 {
            var clock = knix_darwin_rt::DarwinTimespec {};
            if knix_darwin_rt::sys_clock_gettime(knix_darwin_rt::D_CLOCK_REALTIME,clock) != 0 { return EINVAL; }
            end += now - clock.sec*1000 - clock.nsec/1000000;
        }
        if end <= now { return -110; }
    }
    st.threads[st.current].shared_wait = (op & 128) == 0;
    st.threads[st.current].expected = value & 0xffffffff;
    st.threads[st.current].waiting = addr;
    st.threads[st.current].deadline = end;
    st.threads[st.current].mask = mask;
    return 0;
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

fn do_write_bytes(st: GuestState&, fs: knix_darwin_fs::DarwinFs&, fd: i64, data: const u8[:]) -> i64 {
    if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
    let e: knix_darwin_fs::FdEntry& = fs.fds[fd];
    if e.kind == .Free { return EBADF; }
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
    if e.kind == .DevNull { return data.len; }
    if e.kind == .DevFull { return ENOSPC; }
    if e.kind == .HostFile || e.kind == .Pipe || e.kind == .Socket {
        if e.read_only { return EBADF; }
        if data.len == 0 { return 0; }
        let n = knix_darwin_rt::sys_write(e.host_fd, data[0], data.len as u64);
        return if n < 0 { knix_darwin_rt::last_linux_errno() } else { n };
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
        let n = knix_darwin_rt::sys_read(e.host_fd, out[0], out.len as u64);
        return if n < 0 { knix_darwin_rt::last_linux_errno() } else { n };
    }
    if e.kind == .SnapshotFile {
        let snap = knix_resources::file_bytes(files, knix_resources::FileId { e.snap_id }, e.offset, out.len);
        for i in snap.len { out[i] = snap[i]; }
        e.offset += snap.len as u64;
        return snap.len;
    }
    if e.kind == .VirtualText {
        let vt = knix_darwin_fs::fstr_view(e.vtext);
        let total = vt.len as u64;
        if e.offset >= total { return 0; }
        let n = min(out.len as u64, total - e.offset) as i64;
        for i in n { out[i] = vt[(e.offset as i64) + i]; }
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

fn do_openat(fs: knix_darwin_fs::DarwinFs&, files: const knix_resources::VirtualFiles&, dirfd: i64, path_addr: u64, lflags: u64, mode: u64) -> i64 {
    var raw: u8[>..] = [];
    if !knix_darwin_fs::read_guest_cstr(path_addr, raw) { return EFAULT; }
    var base: u8[>..] = [];
    if !resolve_at_base(fs, dirfd, base) { return EBADF; }
    var norm: u8[>..] = [];
    if !knix_darwin_fs::normalize_guest_path(base[..], raw[..], norm) { return ENOENT; }
    let p = norm[..];
    let slot = knix_darwin_fs::alloc_fd(fs);
    if slot < 0 { return EMFILE; }
    let cloexec = (lflags & 0x80000) != 0;

    if p == "/dev/null" { fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .DevNull, cloexec: cloexec }; return slot; }
    if p == "/dev/zero" { fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .DevZero, cloexec: cloexec }; return slot; }
    if p == "/dev/full" { fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .DevFull, cloexec: cloexec }; return slot; }
    if p == "/dev/urandom" || p == "/dev/random" {
        fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .DevRandom, cloexec: cloexec };
        return slot;
    }
    if p == "/etc/resolv.conf" && fs.net.mode == .Online {
        fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .VirtualText, cloexec: cloexec, read_only: true };
        knix_darwin_fs::fstr_set(fs.fds[slot].vtext, "nameserver 1.1.1.1\nnameserver 8.8.8.8\n");
        knix_darwin_fs::fstr_set(fs.fds[slot].guest_path, p);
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
    if midx < 0 { return ENOENT; }
    let wants_write = (lflags & 3) != 0 || (lflags & (0x40 | 0x200)) != 0;
    if fs.mounts[midx].read_only && wants_write { return EROFS; }
    var rel_c: u8[>..] = [];
    knix_darwin_fs::cstr(rel[..], rel_c);
    let dflags = knix_darwin_fs::linux_to_darwin_oflags(lflags);
    let m = ((mode as u32) & ~fs.umask) & 0x1ff;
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
    let _ = description(fs,src);
    var copy = fs.fds[src];
    copy.cloexec = cloexec;
    if copy.host_fd >= 0 && copy.kind != .StdOut && copy.kind != .StdErr && copy.kind != .StdInHost {
        copy.host_fd = knix_darwin_rt::sys_dup(copy.host_fd);
        if copy.host_fd < 0 { return knix_darwin_rt::last_linux_errno(); }
    }
    if copy.port_lock >= 0 {
        copy.port_lock = knix_darwin_rt::sys_dup(copy.port_lock);
        if copy.port_lock < 0 {
            let err = knix_darwin_rt::last_linux_errno();
            let _ = knix_darwin_rt::sys_close(copy.host_fd);
            return err;
        }
    }
    copy.dir_ptr = 0;
    fs.fds[dst] = copy;
    return dst;
}

fn do_close(fs: knix_darwin_fs::DarwinFs&, fd: i64) -> i64 {
    if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
    let e: knix_darwin_fs::FdEntry& = fs.fds[fd];
    if e.kind == .Free { return EBADF; }
    if e.kind == .HostDir && e.dir_ptr != 0 {
        let _ = knix_darwin_rt::sys_closedir(e.dir_ptr);
    } else if e.host_fd >= 0 && e.kind != .StdOut && e.kind != .StdErr && e.kind != .StdInHost {
        let _ = knix_darwin_rt::sys_close(e.host_fd);
    }
    if e.port_lock >= 0 { let _ = knix_darwin_rt::sys_close(e.port_lock); }
    if e.kind == .SshAgentProxy && fs.ssh_active_conns > 0 {
        fs.ssh_active_conns -= 1;
    }
    forget_watches(fs,fd);
    fs.fds[fd] = knix_darwin_fs::FdEntry {};
    return 0;
}

fn do_stat_common(st: const GuestState&, fs: const knix_darwin_fs::DarwinFs&, files: const knix_resources::VirtualFiles&,
                  dirfd: i64, path_addr: u64, dst_addr: u64, flags: u64, is_statx: bool) -> i64 {
    if dst_addr == 0 { return EFAULT; }
    if (flags & 0x1000) != 0 {
        if dirfd < 0 || dirfd >= knix_darwin_fs::MAX_FDS { return EBADF; }
        let e: const knix_darwin_fs::FdEntry& = fs.fds[dirfd];
        if e.kind == .Free { return EBADF; }
        var dst = knix_darwin_rt::DarwinStat {};
        if e.kind == .HostFile || e.kind == .HostDir || e.kind == .Pipe || e.kind == .Socket ||
           e.kind == .StdOut || e.kind == .StdErr || e.kind == .StdInHost {
            if knix_darwin_rt::sys_fstat(e.host_fd, dst) != 0 { return knix_darwin_rt::last_linux_errno(); }
        } else if e.kind == .SnapshotFile {
            let sz = knix_resources::file_size(files, knix_resources::FileId { e.snap_id });
            dst = knix_darwin_fs::synthetic_stat(0x8124, sz, (1000 + e.snap_id) as u64);
        } else if e.kind == .VirtualText {
            dst = knix_darwin_fs::synthetic_stat(0x8124, e.vtext.len, 900);
        } else {
            dst = knix_darwin_fs::synthetic_stat(0x21b6, 0, 500);
        }
        return if is_statx {
            knix_darwin_fs::write_linux_statx(dst_addr, dst, st.creds.user.effective, st.creds.group.effective)
        } else {
            knix_darwin_fs::write_linux_stat(dst_addr, dst, st.creds.user.effective, st.creds.group.effective)
        };
    }
    var raw: u8[>..] = [];
    if !knix_darwin_fs::read_guest_cstr(path_addr, raw) { return EFAULT; }
    var base: u8[>..] = [];
    if !resolve_at_base(fs, dirfd, base) { return EBADF; }
    var norm: u8[>..] = [];
    if !knix_darwin_fs::normalize_guest_path(base[..], raw[..], norm) { return ENOENT; }
    let p = norm[..];

    var dst = knix_darwin_rt::DarwinStat {};
    if p == "/run/krun-agent/ssh-agent.sock" && fs.net.ssh_agent_enabled && fs.net.mode == .Online {
        dst = knix_darwin_fs::synthetic_stat(0xc180, 0, 4058);
    } else if p == "/dev/null" || p == "/dev/zero" || p == "/dev/full" || p == "/dev/urandom" || p == "/dev/random" {
        dst = knix_darwin_fs::synthetic_stat(0x21b6, 0, 500);
    } else if p == "/etc/resolv.conf" && fs.net.mode == .Online {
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
            let midx = knix_darwin_fs::resolve_mount(fs, p, rel);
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

fn do_getdents64(fs: knix_darwin_fs::DarwinFs&, fd: i64, buf_addr: u64, count: u64) -> i64 {
    if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
    let e: knix_darwin_fs::FdEntry& = fs.fds[fd];
    if e.kind != .HostDir { return ENOTDIR; }
    if e.dir_ptr == 0 {
        let dup_fd = knix_darwin_rt::sys_dup(e.host_fd);
        if dup_fd < 0 { return knix_darwin_rt::last_linux_errno(); }
        let dp = knix_darwin_rt::sys_fdopendir(dup_fd);
        if dp == 0 { let _ = knix_darwin_rt::sys_close(dup_fd); return knix_darwin_rt::last_linux_errno(); }
        e.dir_ptr = dp;
    }
    var written: u64 = 0;
    var dent_raw: u8[280] = [0; 280];
    while written + 24 < count {
        let ent = knix_darwin_rt::sys_readdir(e.dir_ptr);
        if ent == 0 { break; }
        var hdr: u8[21] = [0; 21];
        let _ = knix_darwin_rt::knix_darwin_read_mem(hdr[0], ent, 21);
        let d_ino = read_le64(hdr[..], 0);
        let d_off = read_le64(hdr[..], 8);
        let d_namlen = read_le16(hdr[..], 18) as u64;
        let d_type = hdr[20];
        let reclen = align_up(19 + d_namlen + 1, 8);
        if reclen > 280 || written + reclen > count {
            if written > 0 { break; }
            return EINVAL;
        }
        for i in reclen as i64 { dent_raw[i] = 0; }
        knix_darwin_fs::put_le64(dent_raw[..], 0, d_ino);
        knix_darwin_fs::put_le64(dent_raw[..], 8, d_off);
        knix_darwin_fs::put_le16(dent_raw[..], 16, reclen);
        dent_raw[18] = d_type;
        let _ = knix_darwin_rt::knix_darwin_read_mem(dent_raw[19], ent + 21, d_namlen);
        let _ = knix_darwin_rt::knix_darwin_write_mem(buf_addr + written, dent_raw[0], reclen);
        written += reclen;
    }
    return written as i64;
}

fn do_socket(fs: knix_darwin_fs::DarwinFs&, ldom: u64, ltype: u64, proto: u64) -> i64 {
    let dom = (ldom & 0xffffffff) as i32;
    let base_type = (ltype & 0xf) as i32;
    let nonblock = (ltype & 0x800) != 0;
    let cloexec = (ltype & 0x80000) != 0;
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
        kind: .Socket, host_fd: hfd, cloexec: cloexec,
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
        if !is_bind && port == 853 && (fs.net.allow_count > 0 || fs.net.deny_count > 0) { return EPERM; }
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
        if !is_bind && port == 853 && (fs.net.allow_count > 0 || fs.net.deny_count > 0) { return EPERM; }
        for i in 28 { out[i] = raw[i]; }
        out[0] = 28;
        out[1] = knix_darwin_rt::D_AF_INET6 as u8;
        return 28;
    }
    return EAFNOSUPPORT;
}

fn do_connect(fs: knix_darwin_fs::DarwinFs&, fd: i64, addr_va: u64, addr_len: u64) -> i64 {
    if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
    let e: knix_darwin_fs::FdEntry& = fs.fds[fd];
    if e.kind != .Socket { return ENOTSOCK; }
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
        var rel: u8[>..] = [];
        let midx = knix_darwin_fs::resolve_mount(fs, norm[..], rel);
        if midx < 0 { return ENOENT; }
        var host_p: u8[>..] = [];
        host_p.append(knix_darwin_fs::fstr_view(fs.mounts[midx].host_root));
        if rel[..] != "." { host_p.push(47); host_p.append(rel[..]); }
        if host_p.len >= 104 { return EINVAL; }
        var sun: u8[106] = [0; 106];
        let slen = 2 + host_p.len + 1;
        sun[0] = slen as u8;
        sun[1] = knix_darwin_rt::D_AF_UNIX as u8;
        for k in host_p.len { sun[2 + k] = host_p[k]; }
        return if knix_darwin_rt::sys_connect(e.host_fd, sun[0], slen as u32) == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
    }
    var daddr: u8[128] = [0; 128];
    var is_dns = false;
    let dlen = translate_and_check_sockaddr(fs, addr_va, addr_len, daddr[..], e.sock_type == 2, false, is_dns);
    if dlen < 0 { return dlen; }
    if fs.net.pod.id.len > 0 && e.port_lock < 0 {
        let rc = pod_autobind(fs,fd);
        if rc < 0 { return rc; }
    }
    e.sock_dns_peer = is_dns;
    return if knix_darwin_rt::sys_connect(e.host_fd, daddr[0], dlen as u32) == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
}

fn pod_bind(e: knix_darwin_fs::FdEntry&, daddr: const u8[:], dlen: i64) -> i64 {
    if e.port_lock >= 0 { return EINVAL; }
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
    e.port_lock = lock;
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

// Linux arm64 epoll_event is 16 bytes, including padding before data.u64.
// Keep registrations by open file description so dup and descriptor reuse
// cannot forward an old event to a new pipe or socket.
fn description(fs: knix_darwin_fs::DarwinFs&, fd: i64) -> i64 {
    if fs.fds[fd].description == 0 {
        fs.serial += 1;
        fs.fds[fd].description = fs.serial;
    }
    return fs.fds[fd].description;
}

fn forget_watches(fs: knix_darwin_fs::DarwinFs&, fd: i64) {
    let id = fs.fds[fd].description;
    if id == 0 { return; }
    var replacement: i64 = -1;
    for i in knix_darwin_fs::MAX_FDS {
        if i != fd && fs.fds[i].description == id { replacement = i; break; }
    }
    for i in fs.watches.len {
        let w: knix_darwin_fs::Watch& = fs.watches[i];
        if replacement < 0 && (w.owner == id || w.target == id) { w.owner = 0; }
        else if w.target == id && w.live_fd == fd { w.live_fd = replacement; }
    }
}

fn event_control(fs: knix_darwin_fs::DarwinFs&, ep: i64, op: u64, fd: i64, addr: u64) -> i64 {
    if fd < 0 || fd >= fs.fds.len || fs.fds[fd].kind == .Free { return EBADF; }
    if ep == fd { return EINVAL; }
    if fs.fds[fd].kind != .Pipe && fs.fds[fd].kind != .Socket { return EPERM; }
    if op < 1 || op > 3 { return EINVAL; }
    let owner = fs.fds[ep].description;
    let target = description(fs,fd);
    var index: i64 = -1;
    var empty: i64 = -1;
    for i in fs.watches.len {
        let w: const knix_darwin_fs::Watch& = fs.watches[i];
        if w.owner == 0 { empty = i; }
        if w.owner == owner && w.target == target && w.fd == fd { index = i; break; }
    }
    if index >= 0 && op == 1 { return EEXIST; }
    if index < 0 && op != 1 { return ENOENT; }
    if op == 2 { fs.watches[index].owner = 0; return 0; }
    if !guest_ptr_ok(addr,16) { return EFAULT; }
    var raw: u8[16] = [0;16];
    let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0],addr,16);
    let mask = read_le32(raw[..],0);
    // Only level-triggered IN/PRI/OUT, ERR/HUP and ONESHOT are supported.
    if (mask & 0xbfffffe0) != 0 { return EOPNOTSUPP; }
    if index < 0 { index = empty; }
    if index < 0 { return ENOSPC; }
    fs.watches[index] = knix_darwin_fs::Watch { owner: owner, target: target, fd: fd,
        live_fd: fd, mask: mask, data: read_le64(raw[..],8) };
    return 0;
}

// Darwin and Linux assign different numbers to user signals. Each fork
// family has private shared mailboxes, indexed by Darwin PID (1..99999).
// Byte zero denotes membership. Standard signals coalesce while blocked.
fn member(st: GuestState&, pid: i64) -> u64 {
    if pid <= 0 || pid >= PID_LIMIT { return 0; }
    return st.family + (pid as u64)*(SIGNAL_SLOTS as u64);
}

fn register_member(st: GuestState&, pid: i64) -> u64 {
    let slot = member(st,pid);
    var flag: u8 = 1;
    if slot != 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(slot,flag,1); }
    return slot;
}

fn forget_member(st: GuestState&, pid: i64) {
    let slot = member(st,pid);
    var empty: u8[SIGNAL_SLOTS] = [0;SIGNAL_SLOTS];
    if slot != 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(slot,empty[0],SIGNAL_SLOTS as u64); }
}

fn routed_signal(sig: i64) -> bool {
    return sig == 1 || sig == 2 || sig == 3 || sig == 10 || sig == 12 || sig == 15 || sig == 23;
}

fn incoming(st: GuestState&) -> i64 {
    var pending: u8[SIGNAL_SLOTS] = [0;SIGNAL_SLOTS];
    let _ = knix_darwin_rt::knix_darwin_read_mem(pending[0],st.inbox,SIGNAL_SLOTS as u64);
    for sig in pending.len {
        if sig > 0 && pending[sig] != 0 && (st.threads[st.current].blocked & ((1 as u64) << (sig-1))) == 0 { return sig; }
    }
    return 0;
}

// Reap once and retain the status until the Linux caller consumes it.
fn child_ready(st: GuestState&) -> bool {
    if st.child_pid == 0 && read_le64(st.child_action[..],0)>1 {
        var status: i32 = 0;
        let pid = knix_darwin_rt::sys_waitpid(-1,status,1);
        if pid > 0 {
            forget_member(st,pid);
            st.child_pid = pid;
            st.child_status = status;
            st.child_pending = true;
        }
    }
    return st.child_pending && (st.threads[st.current].blocked & 65536) == 0;
}

fn event_wait(st: GuestState&, fs: knix_darwin_fs::DarwinFs&, ep: i64, addr: u64, limit: i64, timeout: i32) -> i64 {
    if limit <= 0 || limit > 134217727 { return EINVAL; }
    if !guest_ptr_ok(addr,16) { return EFAULT; }
    var fds: knix_darwin_rt::DarwinPollFd[256] = [knix_darwin_rt::DarwinPollFd {};256];
    var indices: i64[256] = [0;256];
    var count: i64 = 0;
    let start = fs.fds[ep].offset as i64;
    for j in fs.watches.len {
        let i = (start+j) % fs.watches.len;
        let w: const knix_darwin_fs::Watch& = fs.watches[i];
        if w.owner != fs.fds[ep].description || w.disabled { continue; }
        indices[count] = i;
        fds[count] = knix_darwin_rt::DarwinPollFd { fd: fs.fds[w.live_fd].host_fd, events: (w.mask & 7) as i16 };
        count += 1;
    }
    var rc: i32 = 0;
    let started = knix_darwin_rt::monotonic_ms();
    loop {
        let now = knix_darwin_rt::monotonic_ms();
        let remaining = if timeout < 0 { -1 } else { max(0,timeout-(now-started)) };
        var wait = remaining;
        if st.alarm.delivery_tid == 0 {
            if incoming(st) != 0 { return EINTR; }
            if wait < 0 || wait > 50 { wait = 50; }
            if read_le64(st.child_action[..],0)>1 {
                if child_ready(st) { return EINTR; }
            }
            if st.alarm.expires != 0 && (st.threads[st.current].blocked & 8192) == 0 {
                let left = st.alarm.expires-now;
                if left <= 0 { return EINTR; }
                if wait < 0 || wait > left { wait = left; }
            }
        }
        rc = knix_darwin_rt::sys_poll(fds[0],count as u32,wait as! i32);
        if rc != 0 || wait == remaining { break; }
    }
    if rc < 0 { return knix_darwin_rt::last_linux_errno(); }
    var sent: i64 = 0;
    for j in count {
        let events = fds[j].revents & 31;
        if events == 0 { continue; }
        let i = indices[j];
        let w: knix_darwin_fs::Watch& = fs.watches[i];
        var out: u8[16] = [0;16];
        knix_darwin_fs::put_le32(out[..],0,events as u64);
        knix_darwin_fs::put_le64(out[..],8,w.data);
        let _ = knix_darwin_rt::knix_darwin_write_mem(addr+(sent as u64)*16,out[0],16);
        w.disabled = (w.mask & 0x40000000) != 0;
        fs.fds[ep].offset = (i+1) as u64;
        sent += 1;
        if sent == limit { break; }
    }
    return sent;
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
    action: u8[32] = [0;32],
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
// Install a musl handler at a syscall boundary. The single saved frame
// serializes deliveries until rt_sigreturn restores the interrupted mask.
fn enter_handler(st: GuestState&, regs: knix_darwin_rt::DarwinRegs&, sig: i64, action: const u8[:]) {
    let t: Thread& = st.threads[st.current];
    st.alarm.delivery_tid = t.tid;
    st.alarm.resume = regs;
    st.alarm.saved_mask = t.blocked;
    t.blocked |= read_le64(action,24) & ~0x40100;
    if (read_le64(action,8) & 0x40000000) == 0 { t.blocked |= (1 as u64) << (sig-1); }
    regs.x[0] = sig as u64;
    regs.x[30] = read_le64(action,16);
    regs.pc = read_le64(action,0);
}

fn alarm_delivery(st: GuestState&, regs: knix_darwin_rt::DarwinRegs&) {
    let timer: Alarm& = st.alarm;
    if timer.delivery_tid != 0 { return; }
    let sig = incoming(st);
    if sig != 0 {
        var clear: u8 = 0;
        let _ = knix_darwin_rt::knix_darwin_write_mem(st.inbox+(sig as u64),clear,1);
        let action: const Disposition& = st.dispositions[sig];
        let handler = read_le64(action.action[..],0);
        // PostgreSQL installs a SIGURG handler to wake its self-pipe.
        // Without a handler, Linux ignores SIGURG.
        if handler == 1 || (handler == 0 && sig == 23) { return; }
        if handler == 0 {
            st.exited = true;
            st.exit_code = 128+sig;
            return;
        }
        enter_handler(st,regs,sig,action.action[..]);
        return;
    }
    if child_ready(st) && read_le64(st.child_action[..],0)>1 {
        st.child_pending = false;
        enter_handler(st,regs,17,st.child_action[..]);
        return;
    }
    if timer.expires == 0 || (st.threads[st.current].blocked & 8192) != 0 { return; }
    let now = knix_darwin_rt::monotonic_ms();
    if timer.expires > now { return; }
    if timer.interval > 0 { timer.expires = now + timer.interval - (now-timer.expires)%timer.interval; }
    else { timer.expires = 0; }
    let handler = read_le64(timer.action[..],0);
    let restorer = read_le64(timer.action[..],16);
    if handler == 1 { return; }
    if handler == 0 || restorer == 0 {
        st.exited = true;
        st.exit_code = 142;
        return;
    }
    enter_handler(st,regs,14,timer.action[..]);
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

    if nr >= 194 && nr <= 197 { return segment_call(st,nr,a0,a1,a2); }
    if nr == 215 || nr == 226 || (nr == 222 && (a3 & 0x10) != 0) {
        if a1 > 0xffffffffffffffff - a0 { return EINVAL; }
        for i in st.segments.len {
            let s: const Segment& = st.segments[i];
            if s.id != 0 && a0 < s.base + align_up(s.size,PAGE_SIZE) && a0+a1 > s.base { return EACCES; }
        }
    }
    if nr == 20 {
        if a0 != 0 && a0 != 0x80000 { return EINVAL; }
        let slot = knix_darwin_fs::alloc_fd(fs);
        if slot < 0 { return EMFILE; }
        fs.fds[slot] = knix_darwin_fs::FdEntry { kind: .Epoll, cloexec: a0 != 0 };
        let _ = description(fs,slot);
        return slot;
    }
    if nr == 21 || nr == 22 {
        let ep = fd_arg(a0);
        if ep < 0 || ep >= fs.fds.len || fs.fds[ep].kind == .Free { return EBADF; }
        if fs.fds[ep].kind != .Epoll { return EINVAL; }
        if nr == 21 { return event_control(fs,ep,a1,fd_arg(a2),a3); }
        if a4 != 0 { return EOPNOTSUPP; }
        return event_wait(st,fs,ep,a1,fd_arg(a2),fd_arg(a3) as! i32);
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
            if r > 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(a1, buf[0], r as u64); }
            return if r < 0 { knix_darwin_rt::last_linux_errno() } else { r };
        }
        if e.kind != .HostFile || e.read_only { return EBADF; }
        let _ = knix_darwin_rt::knix_darwin_read_mem(buf[0], a1, n as u64);
        let w = knix_darwin_rt::sys_pwrite(e.host_fd, buf[0], n as u64, off);
        return if w < 0 { knix_darwin_rt::last_linux_errno() } else { w };
    }
    if nr == 56 { return do_openat(fs, files, fd_arg(a0), a1, a2, a3); }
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
        if e.kind == .SnapshotFile || e.kind == .VirtualText || e.kind == .StdInSnapshot {
            let sz: i64 = if e.kind == .SnapshotFile { knix_resources::file_size(files, knix_resources::FileId { e.snap_id }) }
                          else if e.kind == .VirtualText { e.vtext.len }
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
    if nr == 61 { return do_getdents64(fs, fd_arg(a0), a1, a2); }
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
        if nr == 78 && norm[..] == "/proc/self/exe" {
            let ex = knix_darwin_fs::fstr_view(fs.exe_path);
            let take = min(ex.len as u64, a3);
            if take > 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(a2, ex[0], take); }
            return take as i64;
        }
        var rel: u8[>..] = [];
        let midx = knix_darwin_fs::resolve_mount(fs, norm[..], rel);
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
            return if rc == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
        }
        if nr == 35 {
            let df = if (a2 & 0x200) != 0 { knix_darwin_rt::AT_REMOVEDIR } else { 0 };
            let rc = knix_darwin_rt::sys_unlinkat(fs.mounts[midx].root_fd, rel_c[0], df);
            return if rc == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
        }
        if nr == 53 {
            let rc = knix_darwin_rt::sys_fchmodat(fs.mounts[midx].root_fd, rel_c[0], (a2 as u32) & 0xfff, 0);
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
        knix_darwin_fs::put_le64(sf[..], 0, 0x01021994);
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
    if nr == 73 {
        let nfds = min(a1, 64) as i64;
        var pfds: knix_darwin_rt::DarwinPollFd[64] = [knix_darwin_rt::DarwinPollFd {}; 64];
        var g_fds: i64[64] = [-1; 64];
        var pbuf: u8[8] = [0; 8];
        for i in nfds {
            let _ = knix_darwin_rt::knix_darwin_read_mem(pbuf[0], a0 + (i as u64) * 8, 8);
            let gfd = read_le32(pbuf[..], 0) as! i32 as i64;
            let ev = read_le16(pbuf[..], 4) as! i16;
            g_fds[i] = gfd;
            var hfd: i32 = -1;
            if gfd >= 0 && gfd < knix_darwin_fs::MAX_FDS && fs.fds[gfd].host_fd >= 0 { hfd = fs.fds[gfd].host_fd; }
            pfds[i] = knix_darwin_rt::DarwinPollFd { fd: hfd, events: ev, revents: 0 };
        }
        var timeout_ms: i32 = -1;
        if a2 != 0 {
            var raw_ts: u8[16] = [0; 16];
            let _ = knix_darwin_rt::knix_darwin_read_mem(raw_ts[0], a2, 16);
            let sec = read_le64(raw_ts[..], 0) as! i64;
            let nsec = read_le64(raw_ts[..], 8) as! i64;
            timeout_ms = min(max(0, sec * 1000 + nsec / 1000000), 60000) as i32;
        }
        let rc = if nfds > 0 { knix_darwin_rt::sys_poll(pfds[0], nfds as u32, timeout_ms) } else { 0 };
        if rc < 0 { return knix_darwin_rt::last_linux_errno(); }
        for i in nfds {
            knix_darwin_fs::put_le32(pbuf[..], 0, g_fds[i] as! u64);
            knix_darwin_fs::put_le16(pbuf[..], 4, pfds[i].events as! u16);
            knix_darwin_fs::put_le16(pbuf[..], 6, pfds[i].revents as! u16);
            let _ = knix_darwin_rt::knix_darwin_write_mem(a0 + (i as u64) * 8, pbuf[0], 8);
        }
        return rc as i64;
    }
    // Linux arm64 truncate(path, length). PostgreSQL truncates dropped
    // relations by name before unlinking them at the next checkpoint.
    if nr == 45 {
        let length = a1 as! i64;
        if length < 0 { return EINVAL; }
        // Resolve through the guest mount like openat. Never create a
        // missing relation or truncate before checking the file type.
        let fd = do_openat(fs, files, -100, a0, 0x801, 0); // O_WRONLY | O_NONBLOCK
        if fd < 0 { return fd; }
        defer { let _ = do_close(fs, fd); }
        let entry = fs.fds[fd];
        if entry.kind == .HostDir { return EISDIR; }
        if entry.kind != .HostFile { return EINVAL; }
        var st = knix_darwin_rt::DarwinStat {};
        if knix_darwin_rt::sys_fstat(entry.host_fd, st) != 0 { return knix_darwin_rt::last_linux_errno(); }
        if (st.mode & 0xf000) != 0x8000 { return EINVAL; }
        if knix_darwin_rt::sys_ftruncate(entry.host_fd, length) != 0 { return knix_darwin_rt::last_linux_errno(); }
        return 0;
    }
    if nr == 46 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind != .HostFile || fs.fds[fd].read_only { return EBADF; }
        return if knix_darwin_rt::sys_ftruncate(fs.fds[fd].host_fd, a1 as! i64) == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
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
        var pfds: i32[2] = [-1, -1];
        if knix_darwin_rt::sys_pipe(pfds[0]) != 0 { return knix_darwin_rt::last_linux_errno(); }
        if (a1 & 0x800) != 0 {
            for i in 2 {
                let status=pipe_status(pfds[i],true,a1);
                if status<0 {
                    let _=knix_darwin_rt::sys_close(pfds[0]);
                    let _=knix_darwin_rt::sys_close(pfds[1]);
                    return status;
                }
            }
        }
        let rfd = knix_darwin_fs::alloc_fd(fs);
        if rfd < 0 { let _ = knix_darwin_rt::sys_close(pfds[0]); let _ = knix_darwin_rt::sys_close(pfds[1]); return EMFILE; }
        let cloexec = (a1 & 0x80000) != 0;
        fs.fds[rfd] = knix_darwin_fs::FdEntry { kind: .Pipe, host_fd: pfds[0], cloexec: cloexec };
        let wfd = knix_darwin_fs::alloc_fd(fs);
        if wfd < 0 { let _ = do_close(fs, rfd); let _ = knix_darwin_rt::sys_close(pfds[1]); return EMFILE; }
        fs.fds[wfd] = knix_darwin_fs::FdEntry { kind: .Pipe, host_fd: pfds[1], cloexec: cloexec };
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
        if (fs.fds[fd].kind == .Pipe || fs.fds[fd].kind == .Socket) && (cmd == 3 || cmd == 4) {
            return pipe_status(fs.fds[fd].host_fd,cmd==4,a2);
        }
        if cmd == 3 { return fs.fds[fd].flags as i64; }
        if cmd == 4 { fs.fds[fd].flags = a2; return 0; }
        if cmd >= 5 && cmd <= 7 {
            if fs.fds[fd].kind != .HostFile { return EBADF; }
            return file_record_lock(fs.fds[fd].host_fd,cmd,a2);
        }
        if cmd == 0 || cmd == 1030 {
            let nfd = knix_darwin_fs::alloc_fd(fs, a2 as i64);
            if nfd < 0 { return EMFILE; }
            return duplicate_fd(fs, fd, nfd, cmd == 1030);
        }
        return 0;
    }
    if nr == 29 { return ENOTTY; }
    if nr == 166 { let prev = fs.umask; fs.umask = (a0 as u32) & 0x1ff; return prev as i64; }

    if nr == 214 {
        if a0 == 0 || a0 < st.brk_base || a0 > st.brk_limit { return st.brk_cur as i64; }
        let old_end = align_up(st.brk_cur, PAGE_SIZE);
        let new_end = align_up(a0, PAGE_SIZE);
        if new_end > old_end {
            let mp = knix_darwin_rt::sys_mmap(old_end, new_end - old_end,
                knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE,
                knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON | knix_darwin_rt::MAP_FIXED, -1, 0);
            if mp != old_end { return st.brk_cur as i64; }
        }
        st.brk_cur = a0;
        return st.brk_cur as i64;
    }
    if nr == 222 {
        if a1 == 0 { return EINVAL; }
        let len = align_up(a1, PAGE_SIZE);
        let prot = (a2 & 7) as i32;
        if (prot & knix_darwin_rt::PROT_WRITE) != 0 && (prot & knix_darwin_rt::PROT_EXEC) != 0 { return EACCES; }
        let is_fixed = (a3 & 0x10) != 0;
        let is_anon = (a3 & 0x20) != 0;
        var dflags = knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON;
        var shared_slot: i64 = -1;
        if (a3 & 3) == 1 {
            if (prot & knix_darwin_rt::PROT_EXEC) != 0 { return EACCES; }
            if is_fixed { return EOPNOTSUPP; }
            for i in st.shared.len {
                if st.shared[i].end == 0 { shared_slot = i; break; }
            }
            if shared_slot < 0 { return ENOMEM; }
            if !is_anon {
                let fd = fd_arg(a4);
                if fd < 0 || fd >= fs.fds.len || fs.fds[fd].kind != .HostFile { return EBADF; }
                if (prot & knix_darwin_rt::PROT_WRITE) != 0 && fs.fds[fd].read_only { return EACCES; }
                if a5 % PAGE_SIZE != 0 || a5 > 0x7fffffffffffffff { return EINVAL; }
                let shared = knix_darwin_rt::sys_mmap(0,len,prot,knix_darwin_rt::MAP_SHARED,
                    fs.fds[fd].host_fd,a5 as i64);
                if shared == knix_darwin_rt::MAP_FAILED { return knix_darwin_rt::last_linux_errno(); }
                st.shared[shared_slot] = SharedMapping { requested: a1, start: shared, end: shared+len };
                return shared as! i64;
            }
            dflags = knix_darwin_rt::MAP_SHARED | knix_darwin_rt::MAP_ANON;
        }
        if is_fixed { dflags |= knix_darwin_rt::MAP_FIXED; }
        let init_prot = if (prot & knix_darwin_rt::PROT_EXEC) != 0 || !is_anon {
            knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE
        } else { prot };
        let mp = knix_darwin_rt::sys_mmap(if is_fixed { a0 } else { 0 }, len, init_prot, dflags, -1, 0);
        if mp == knix_darwin_rt::MAP_FAILED { return ENOMEM; }
        if shared_slot >= 0 { st.shared[shared_slot] = SharedMapping { requested: a1, start: mp, end: mp+len }; }
        if !is_anon {
            let fd = (a4 & 0xffffffff) as! i32 as i64;
            if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { let _ = knix_darwin_rt::sys_munmap(mp, len); return EBADF; }
            let e: const knix_darwin_fs::FdEntry& = fs.fds[fd];
            if e.kind == .SnapshotFile {
                let snap = knix_resources::file_bytes(files, knix_resources::FileId { e.snap_id }, a5, len as i64);
                if snap.len > 0 { let _ = knix_darwin_rt::knix_darwin_write_mem(mp, snap[0], snap.len as u64); }
            } else if e.kind == .HostFile {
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
            } else {
                let _ = knix_darwin_rt::sys_munmap(mp, len);
                return EBADF;
            }
        }
        if (prot & knix_darwin_rt::PROT_EXEC) != 0 {
            var cbuf: u8[>..] = [];
            cbuf.resize(len as i64, 0);
            let _ = knix_darwin_rt::knix_darwin_read_mem(cbuf[0], mp, len);
            let _, ok = knix_arm64_user::validate_and_patch_segment(cbuf[..], mp, st.stub_va);
            if !ok { let _ = knix_darwin_rt::sys_munmap(mp, len); return EACCES; }
            let _ = knix_darwin_rt::knix_darwin_write_mem(mp, cbuf[0], len);
        }
        if init_prot != prot {
            let _ = knix_darwin_rt::sys_mprotect(mp, len, prot);
        }
        if (prot & knix_darwin_rt::PROT_EXEC) != 0 {
            knix_darwin_rt::sys_icache_invalidate(mp, len);
        }
        return mp as! i64;
    }
    if nr == 215 {
        // A shared allocation owns the entire final host page even if the
        // originally requested byte length was smaller than a Darwin page.
        for i in st.shared.len {
            let m = st.shared[i];
            if m.end != 0 && m.start == a0 && a1 >= m.requested && a1 <= m.end-m.start {
                if knix_darwin_rt::sys_munmap(m.start,m.end-m.start) != 0 { return EINVAL; }
                st.shared[i] = SharedMapping {};
                return 0;
            }
        }
        // Only unmap complete 16 KiB host pages strictly inside [a0, a0 + a1) so 4 KiB sub-page
        // munmaps from musl/glibc never unmap an adjacent live 4 KiB region on the same 16 KiB page.
        if a1 == 0 { return EINVAL; }
        let start = align_up(a0, PAGE_SIZE);
        let end = align_down(a0 + a1, PAGE_SIZE);
        if end <= start { return 0; }
        return if knix_darwin_rt::sys_munmap(start, end - start) == 0 { 0 } else { EINVAL };
    }
    if nr == 226 {
        let prot = (a2 & 7) as i32;
        if (prot & knix_darwin_rt::PROT_WRITE) != 0 && (prot & knix_darwin_rt::PROT_EXEC) != 0 { return EACCES; }
        if a1 == 0 { return 0; }
        // A forked writer can modify a shared page after validation.
        // Shared data mappings must stay non-executable.
        if (prot & knix_darwin_rt::PROT_EXEC) != 0 {
            if a1 > 0xffffffffffffffff - a0 { return EINVAL; }
            for i in st.shared.len {
                if st.shared[i].end > a0 && st.shared[i].start < a0+a1 { return EACCES; }
            }
        }
        // Sub-16 KiB PROT_NONE guard-page mprotect must not strip permissions from live sibling 4 KiB pages.
        if prot == knix_darwin_rt::PROT_NONE {
            let start = align_up(a0, PAGE_SIZE);
            let end = align_down(a0 + a1, PAGE_SIZE);
            if end <= start { return 0; }
            let rc = knix_darwin_rt::sys_mprotect(start, end - start, prot);
            return if rc == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
        }
        let start = align_down(a0, PAGE_SIZE);
        let end = align_up(a0 + a1, PAGE_SIZE);
        let len = end - start;
        if (prot & knix_darwin_rt::PROT_EXEC) != 0 {
            let _ = knix_darwin_rt::sys_mprotect(start, len, knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE);
            var cbuf: u8[>..] = [];
            cbuf.resize(len as i64, 0);
            let _ = knix_darwin_rt::knix_darwin_read_mem(cbuf[0], start, len);
            let _, ok = knix_arm64_user::validate_and_patch_segment(cbuf[..], start, st.stub_va);
            if !ok { return EACCES; }
            let _ = knix_darwin_rt::knix_darwin_write_mem(start, cbuf[0], len);
        }
        let rc = knix_darwin_rt::sys_mprotect(start, len, prot);
        if rc == 0 && (prot & knix_darwin_rt::PROT_EXEC) != 0 { knix_darwin_rt::sys_icache_invalidate(start, len); }
        return if rc == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
    }
    if nr == 233 {
        // Darwin guest pages have no lazy-free state. Never claim that a
        // MADV_FREE request was applied when the mapping stays resident.
        if a2 == 8 { return EINVAL; }
        return 0;
    }

    if nr == 93 && st.active > 1 {
        let clear = st.threads[st.current].clear_addr;
        if clear != 0 && guest_ptr_ok(clear,4) {
            let _ = knix_darwin_rt::knix_darwin_zero_mem(clear,4);
            let _ = wake_threads(st,clear,1,0xffffffff);
        }
        st.threads[st.current] = Thread {};
        st.active -= 1;
        return 0;
    }
    if nr == 93 || nr == 94 {
        st.exited = true;
        st.exit_code = (a0 & 0xff) as i64;
        return 0;
    }
    if nr == 220 {
        // musl posix_spawn uses CLONE_VM | CLONE_VFORK | SIGCHLD.
        // Keep a private child stack. Block the parent until exec or exit.
        let spawn = a0 == 0x4111;
        if (a0 & 0x100) != 0 && !spawn { return thread_clone(st,regs); }
        if st.active > 1 || st.spawn_notify >= 0 { return EAGAIN; }
        var barrier: i32[2] = [-1;2];
        if spawn && knix_darwin_rt::sys_pipe(barrier[0]) != 0 { return knix_darwin_rt::last_linux_errno(); }
        let pid = knix_darwin_rt::sys_fork();
        if pid < 0 {
            let err = knix_darwin_rt::last_linux_errno();
            if spawn {
                let _ = knix_darwin_rt::sys_close(barrier[0]);
                let _ = knix_darwin_rt::sys_close(barrier[1]);
            }
            return err;
        }
        if pid > 0 { let _ = register_member(st,pid); }
        if spawn && pid > 0 {
            let _ = knix_darwin_rt::sys_close(barrier[1]);
            var discard: u8 = 0;
            while knix_darwin_rt::sys_read(barrier[0],discard,1) < 0 {
                if knix_darwin_rt::last_linux_errno() != EINTR { break; }
            }
            let _ = knix_darwin_rt::sys_close(barrier[0]);
        }
        if pid == 0 {
            if spawn {
                let _ = knix_darwin_rt::sys_close(barrier[0]);
                st.spawn_notify = barrier[1];
            }
            if a1 != 0 { regs.sp = a1; }
            st.child_pid = 0; st.child_pending = false;
            st.alarm.expires = 0;
            st.alarm.delivery_tid = 0;
            st.next_tid = knix_darwin_rt::sys_getpid();
            st.inbox = register_member(st,st.next_tid);
            st.threads[st.current].tid = st.next_tid;
        }
        return pid as i64;
    }
    if nr == 435 { return ENOSYS; }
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
            if got > 0 && (wstat & 127) != 127 { forget_member(st,got); }
        }
        if got < 0 { return knix_darwin_rt::last_linux_errno(); }
        if a1 != 0 {
            var raw: u8[4] = [0; 4];
            knix_darwin_fs::put_le32(raw[..], 0, wstat as! u64);
            let _ = knix_darwin_rt::knix_darwin_write_mem(a1, raw[0], 4);
        }
        return got as i64;
    }
    if nr == 178 { return st.threads[st.current].tid; }
    if nr == 172 { return knix_darwin_rt::sys_getpid() as i64; }
    if nr == 173 { return 1; }
    if nr == 174 { return st.creds.user.real as i64; }
    if nr == 175 { return st.creds.user.effective as i64; }
    if nr == 176 { return st.creds.group.real as i64; }
    if nr == 177 { return st.creds.group.effective as i64; }
    if nr == 96 { st.threads[st.current].clear_addr = a0; return st.threads[st.current].tid; }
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
        var raw: u8[16] = [0; 16];
        let _ = knix_darwin_rt::knix_darwin_read_mem(raw[0], req_va, 16);
        var ts = knix_darwin_rt::DarwinTimespec { sec: read_le64(raw[..], 0) as! i64, nsec: read_le64(raw[..], 8) as! i64 };
        if ts.sec < 0 || ts.nsec < 0 || ts.nsec >= 1000000000 { return EINVAL; }
        let _ = knix_darwin_rt::sys_nanosleep(ts, 0);
        return 0;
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
    if nr == 134 && (a0 == 14 || a0 == 17 || routed_signal(a0 as! i64)) {
        if a3 != 8 { return EINVAL; }
        var action: u8[32] = [0;32];
        if a1 != 0 {
            if !guest_ptr_ok(a1,32) { return EFAULT; }
            let _ = knix_darwin_rt::knix_darwin_read_mem(action[0],a1,32);
            if read_le64(action[..],0)>1 && (read_le64(action[..],8) & 0x4000004) != 0x4000000 { return EOPNOTSUPP; }
        }
        if a2 != 0 {
            if !guest_ptr_ok(a2,32) { return EFAULT; }
            if a0 == 17 { let _ = knix_darwin_rt::knix_darwin_write_mem(a2,st.child_action[0],32); }
            else if a0 != 14 { let _ = knix_darwin_rt::knix_darwin_write_mem(a2,st.dispositions[a0].action[0],32); }
            else { let _ = knix_darwin_rt::knix_darwin_write_mem(a2,st.alarm.action[0],32); }
        }
        if a1 != 0 {
            if a0 == 17 { st.child_action = action; }
            else if a0 != 14 { st.dispositions[a0].action = action; }
            else { st.alarm.action = action; }
        }
        return 0;
    }
    if nr == 135 {
        if a3 != 8 { return EINVAL; }
        let t: Thread& = st.threads[st.current];
        var bits: u8[8] = [0;8];
        let old = t.blocked;
        if a1 != 0 {
            if !guest_ptr_ok(a1,8) { return EFAULT; }
            let _ = knix_darwin_rt::knix_darwin_read_mem(bits[0],a1,8);
            let mask = read_le64(bits[..],0) & ~0x40100;
            if a0 == 0 { t.blocked |= mask; }
            else if a0 == 1 { t.blocked &= ~mask; }
            else if a0 == 2 { t.blocked = mask; }
            else { return EINVAL; }
        }
        if a2 != 0 {
            if !guest_ptr_ok(a2,8) { return EFAULT; }
            knix_darwin_fs::put_le64(bits[..],0,old);
            let _ = knix_darwin_rt::knix_darwin_write_mem(a2,bits[0],8);
        }
        return 0;
    }
    if nr == 139 {
        if st.alarm.delivery_tid != st.threads[st.current].tid { return EINVAL; }
        st.threads[st.current].blocked = st.alarm.saved_mask;
        regs = st.alarm.resume;
        st.alarm.delivery_tid = 0;
        return regs.x[0] as! i64;
    }
    if nr == 134 || nr == 132 || nr == 124 || nr == 167 { return 0; }
    if nr == 261 {
        if a3 != 0 {
            var rl: u8[16] = [0; 16];
            let lim: u64 = if a1 == 7 { 256 } else if a1 == 3 { GUEST_STACK_SIZE } else { 0xffffffffffffffff };
            knix_darwin_fs::put_le64(rl[..], 0, lim);
            knix_darwin_fs::put_le64(rl[..], 8, lim);
            let _ = knix_darwin_rt::knix_darwin_write_mem(a3, rl[0], 16);
        }
        return 0;
    }
    if nr == 123 {
        if a1 < 8 { return EINVAL; }
        var mask: u8[8] = [1, 0, 0, 0, 0, 0, 0, 0];
        let _ = knix_darwin_rt::knix_darwin_write_mem(a2, mask[0], 8);
        return 8;
    }
    if nr == 98 { return futex(st,a0,a1,a2,a3,a5); }

    if nr == 221 {
        // execve(pathname, argv, envp)
        var raw_p: u8[>..] = [];
        if !knix_darwin_fs::read_guest_cstr(a0, raw_p) { return EFAULT; }
        var norm_p: u8[>..] = [];
        if !knix_darwin_fs::normalize_guest_path(knix_darwin_fs::fstr_view(fs.cwd), raw_p[..], norm_p) { return ENOENT; }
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
        } else if !knix_darwin_fs::read_mount_whole_file(fs, norm_p[..], knix_execution::MAX_IMAGE_BYTES, img) {
            return ENOENT;
        }
        var exec_img = LoadedImage {};
        if !load_elf_into_process(img[..], exec_img) { return EACCES; }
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
            var iimg = LoadedImage {};
            if !load_elf_into_process(ib[..], iimg) { return EACCES; }
            entry_pc = iimg.entry;
            interp_base = iimg.load_bias;
            st.stub_va = iimg.stub_va;
        } else {
            st.stub_va = exec_img.stub_va;
        }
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
        knix_darwin_fs::fstr_set(fs.exe_path, norm_p[..]);
        for r in 31 { regs.x[r] = 0; }
        regs.sp = gsp;
        regs.pc = entry_pc;
        regs.tpidr = 0;
        regs.nzcv = 0;
        for i in st.segments.len {
            if st.segments[i].id != 0 { let _ = release_segment(st.segments[i]); }
        }
        st.child_action = [0;32];
        st.dispositions = [Disposition {};SIGNAL_SLOTS];
        st.alarm = Alarm {};
        if st.spawn_notify >= 0 {
            let _ = knix_darwin_rt::sys_close(st.spawn_notify);
            st.spawn_notify = -1;
        }
        return 0;
    }
    if nr == 129 || nr == 130 || nr == 131 {
        let sig = (if nr == 131 { a2 } else { a1 }) as i32;
        if sig == 0 && (nr != 129 || fd_arg(a0) <= 0) { return 0; }
        if nr == 129 {
            let slot = member(st,fd_arg(a0));
            if slot == 0 { return ESRCH; }
            var live: u8 = 0;
            let _ = knix_darwin_rt::knix_darwin_read_mem(live,slot,1);
            if live == 0 { return ESRCH; }
            if sig == 0 { return 0; }
            if !routed_signal(sig) { return EOPNOTSUPP; }
            let _ = knix_darwin_rt::knix_darwin_write_mem(slot+(sig as u64),live,1);
            return 0;
        }
        return 0;
    }
    if nr == 154 || nr == 155 || nr == 156 || nr == 157 { return knix_darwin_rt::sys_getpid() as i64; }
    if nr == 144 || nr == 145 || nr == 146 || nr == 147 || nr == 148 || nr == 149 { return 0; }
    if nr == 179 {
        var si: u8[112] = [0; 112];
        knix_darwin_fs::put_le64(si[..], 0, 1);
        knix_darwin_fs::put_le64(si[..], 32, 256 * 1024 * 1024);
        knix_darwin_fs::put_le64(si[..], 40, 128 * 1024 * 1024);
        knix_darwin_fs::put_le32(si[..], 104, 1);
        let _ = knix_darwin_rt::knix_darwin_write_mem(a0, si[0], 112);
        return 0;
    }
    if nr == 199 {
        if (a0 & 0xffffffff) != 1 { return EAFNOSUPPORT; }
        var sv: i32[2] = [-1, -1];
        let base_t = (a1 & 0xf) as i32;
        let cloexec = (a1 & 0x80000) != 0;
        if knix_darwin_rt::sys_socketpair(knix_darwin_rt::D_AF_UNIX, base_t, 0, sv[0]) != 0 {
            return knix_darwin_rt::last_linux_errno();
        }
        let s0 = knix_darwin_fs::alloc_fd(fs);
        if s0 < 0 { let _ = knix_darwin_rt::sys_close(sv[0]); let _ = knix_darwin_rt::sys_close(sv[1]); return EMFILE; }
        fs.fds[s0] = knix_darwin_fs::FdEntry { kind: .Socket, host_fd: sv[0], cloexec: cloexec, sock_domain: 1, sock_type: base_t };
        let s1 = knix_darwin_fs::alloc_fd(fs);
        if s1 < 0 { let _ = do_close(fs, s0); let _ = knix_darwin_rt::sys_close(sv[1]); return EMFILE; }
        fs.fds[s1] = knix_darwin_fs::FdEntry { kind: .Socket, host_fd: sv[1], cloexec: cloexec, sock_domain: 1, sock_type: base_t };
        var out: u8[8] = [0; 8];
        knix_darwin_fs::put_le32(out[..], 0, s0 as u64);
        knix_darwin_fs::put_le32(out[..], 4, s1 as u64);
        let _ = knix_darwin_rt::knix_darwin_write_mem(a3, out[0], 8);
        return 0;
    }
    if nr == 198 { return do_socket(fs, a0, a1, a2); }
    if nr == 200 { return do_bind(fs, fd_arg(a0), a1, a2); }
    if nr == 201 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind != .Socket { return ENOTSOCK; }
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
        fs.fds[slot] = knix_darwin_fs::FdEntry {
            kind: .Socket, host_fd: cfd, cloexec: nr == 242 && (a3 & 0x80000) != 0,
            sock_domain: fs.fds[fd].sock_domain, sock_type: fs.fds[fd].sock_type,
        };
        let flags: u64 = if nr == 242 { a3 } else { 0 };
        let status = pipe_status(cfd,true,flags);
        if status < 0 { let _ = do_close(fs,slot); return status; }
        if a1 != 0 {
            let rc = copy_socket_address(fs,slot,daddr[..],dlen,a1,a2);
            if rc < 0 { let _ = do_close(fs,slot); return rc; }
        }
        return slot;
    }
    if nr == 203 { return do_connect(fs, fd_arg(a0), a1, a2); }
    if nr == 206 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS { return EBADF; }
        let n = min(a2, 1048576) as i64;
        var buf: u8[>..] = [];
        buf.resize(n, 0);
        if n > 0 { let _ = knix_darwin_rt::knix_darwin_read_mem(buf[0], a1, n as u64); }
        if fs.fds[fd].kind == .SshAgentProxy || a4 == 0 {
            return do_write_bytes(st, fs, fd, buf[..]);
        }
        if fs.fds[fd].kind != .Socket { return ENOTSOCK; }
        var daddr: u8[128] = [0; 128];
        var is_dns = false;
        let dlen = translate_and_check_sockaddr(fs, a4, a5, daddr[..], fs.fds[fd].sock_type == 2, false, is_dns);
        if dlen < 0 { return dlen; }
        if fs.net.pod.id.len > 0 && fs.fds[fd].port_lock < 0 {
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
        if a1 == 1 && a2 == 4 && a3 != 0 {
            var z: u8[4] = [0; 4];
            let _ = knix_darwin_rt::knix_darwin_write_mem(a3, z[0], 4);
        }
        return 0;
    }
    if nr == 210 {
        let fd = (a0 & 0xffffffff) as! i32 as i64;
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind != .Socket { return ENOTSOCK; }
        return if knix_darwin_rt::sys_shutdown(fs.fds[fd].host_fd, a1 as i32) == 0 { 0 } else { knix_darwin_rt::last_linux_errno() };
    }
    if nr == 204 || nr == 205 {
        let fd = fd_arg(a0);
        if fd < 0 || fd >= knix_darwin_fs::MAX_FDS || fs.fds[fd].kind != .Socket { return ENOTSOCK; }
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
    for i in rw_dirs.len / 2 {
        if !knix_darwin_fs::add_mount(fs, rw_dirs[i * 2], rw_dirs[i * 2 + 1], false) {
            report("invalid writable directory mount");
            return 126;
        }
        sb_rw.push(rw_dirs[i * 2 + 1]);
    }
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
    knix_darwin_fs::fstr_set(fs.exe_path, argv[0]);

    var local_img = LoadedImage {};
    if !has_preloaded {
        var image: u8[>..] = [];
        defer knix_darwin_program::release(image);
        let loaded = knix_darwin_program::read_program(if elf_path.len > 0 { elf_path } else { argv[0] },image);
        if loaded < 0 { return 126; }
        if loaded == 0 {
            if elf_path.len > 0 || !knix_darwin_fs::read_mount_whole_file(fs, argv[0], knix_execution::MAX_IMAGE_BYTES as i64, image) {
                report("cannot read ELF image");
                return 126;
            }
        }
        if !load_elf_into_process(image[..], local_img) {
            report("invalid or forbidden AArch64 ELF image");
            return 126;
        }
    }
    let active_img: const LoadedImage& = if has_preloaded { exec_img } else { local_img };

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
        var interp_img = LoadedImage {};
        if !load_elf_into_process(interp_bytes[..], interp_img) {
            report("invalid or forbidden AArch64 ELF interpreter");
            return 126;
        }
        entry_pc = interp_img.entry;
        interp_base = interp_img.load_bias;
        st.stub_va = interp_img.stub_va;
    } else {
        st.stub_va = active_img.stub_va;
    }

    let heap_limit_bytes = knix_limit_calls::arena_bytes(scheduling);
    let heap_raw = knix_darwin_rt::sys_mmap(0, heap_limit_bytes, knix_darwin_rt::PROT_NONE,
        knix_darwin_rt::MAP_PRIVATE | knix_darwin_rt::MAP_ANON, -1, 0);
    if heap_raw == knix_darwin_rt::MAP_FAILED { report("cannot reserve guest heap"); return 125; }
    st.brk_base = heap_raw;
    st.brk_cur = heap_raw;
    st.brk_limit = heap_raw + heap_limit_bytes;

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
        if !knix_darwin_rt::apply_seatbelt(sb_ro[..], sb_rw[..], net_mode_i, ssh_sock_sb, pod_dir[..]) {
            report("failed to apply macOS Seatbelt sandbox");
            return 125;
        }
    }

    if !knix_darwin_rt::install_signal_gates(alt_raw, ALT_STACK_SIZE) {
        report("failed to install macOS signal gates");
        return 125;
    }

    let now_ms = knix_darwin_rt::monotonic_ms();
    st.deadline_ms = if now_ms > 0 { now_ms + st.grants.timeout_ms } else { 0 };
    st.next_tid = knix_darwin_rt::sys_getpid();
    st.family = knix_darwin_rt::sys_mmap(0,(PID_LIMIT*SIGNAL_SLOTS) as u64,knix_darwin_rt::PROT_READ | knix_darwin_rt::PROT_WRITE,
        knix_darwin_rt::MAP_SHARED | knix_darwin_rt::MAP_ANON,-1,0);
    if st.family == knix_darwin_rt::MAP_FAILED { return 125; }
    st.inbox = register_member(st,st.next_tid);
    if st.inbox == 0 { return 125; }
    st.threads[0].tid = st.next_tid;
    let alarm_secs = ((st.grants.timeout_ms + 999) / 1000) as u32;
    if alarm_secs > 0 { let _ = knix_darwin_rt::sys_alarm(alarm_secs + 1); }

    var regs = knix_darwin_rt::DarwinRegs { sp: guest_sp, pc: entry_pc, tpidr: 0, nzcv: 0 };
    while !st.exited {
        let trap = knix_darwin_rt::knix_darwin_resume(regs);
        if trap == 1 {
            let ret = dispatch_syscall(st, fs, files, regs);
            if regs.x[8] == 215 && ret == 0 {
                // Reuse the slot only once every host page has been unmapped.
                // A partial unmap conservatively retains the original range.
                let start = align_up(regs.x[0],PAGE_SIZE);
                let end = align_down(regs.x[0]+regs.x[1],PAGE_SIZE);
                for i in st.shared.len {
                    if st.shared[i].end != 0 && start <= st.shared[i].start && end >= st.shared[i].end {
                        st.shared[i] = SharedMapping {};
                    }
                }
            }
            regs.x[0] = ret as! u64;
            if !st.exited { alarm_delivery(st,regs); }
            if !st.exited && (st.active > 1 || st.threads[st.current].tid == 0 || st.threads[st.current].waiting != 0) {
                schedule(st,regs);
            }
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
    for i in req.rw_dirs.len / 2 {
        out.append(knix_worker_proto::view(payload, req.rw_dirs[i * 2 + 1]));
        out.push(0);
    }
}

// Persistent pre-fork warm worker with verified W^X RX image cache keyed by (path, dev, ino, size, mtime).
// When FLAG_SEAL_WORKER is set, the worker applies Seatbelt ONCE to itself and every forked child inherits
// the exact kernel MAC sandbox in 0 ms; any ELF or sandbox-profile change returns EXIT_RESPAWN_NEEDED (-2) fail-closed.
fn run_darwin_worker<Read>(read: Read) -> i64 {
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
                    if load_elf_into_process(img_bytes[..], fresh) {
                        if fresh.interp_path.len == 0 {
                            unmap_loaded_image(cached_img);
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
            if !knix_darwin_rt::apply_seatbelt(sb_ro[..], sb_rw[..], nm, ssh_ep, "") {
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
        if knix_darwin_rt::sys_pipe(out_p[0]) != 0 || knix_darwin_rt::sys_pipe(err_p[0]) != 0 {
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
            };
            var ident = knix_identity_calls::IdentityGrant {};
            ident.identity.uid = req.uid;
            ident.identity.gid = req.gid;
            var ncfg = knix_darwin_fs::NetConfig {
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
