import std;
import os;
import application.guest_io;
import application.guest_memory;
import application.ro_mount_io;
import application.thread_calls;
import domain.execution.address_space;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.resource_limits;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import domain.policy.credentials;
import domain.resources.descriptor_table;
import domain.resources.unix_sockets;
import domain.resources.virtual_files;
import platform.linux_ro_mounts;
import platform.linux_signal;
import platform.linux_startup;
import platform.linux_trace;
import shim.elf64;
import shim.initial_stack;
import shim.linux_stat;
import shim.linux_x86_64.syscall;

namespace knix_linux_procs;

let WNOHANG: u64 = 1;
let WUNTRACED: u64 = 2;
let WEXITED: u64 = 4;
let WCONTINUED: u64 = 8;
let WNOWAIT: u64 = 0x01000000;

let P_ALL: u64 = 0;
let P_PID: u64 = 1;
let P_PGID: u64 = 2;

let CLD_EXITED: u32 = 1;
let CLD_KILLED: u32 = 2;

let CLONE_VM: u64 = 0x100;
let CLONE_VFORK: u64 = 0x4000;
let CLONE_THREAD: u64 = 0x10000;
let CLONE_PARENT_SETTID: u64 = 0x100000;
let CLONE_CHILD_CLEARTID: u64 = 0x200000;
let CLONE_CHILD_SETTID: u64 = 0x01000000;

struct ChildWait {
    active: bool = false,
    is_waitid: bool = false,
    selector: knix_execution::ProcessSelector = knix_execution::ProcessSelector {},
    options: u64 = 0,
    status_addr: u64 = 0,
    rusage_addr: u64 = 0,
    syscall_op: u64 = 0,
}

struct ProcessClone {
    flags: u64 = 0,
    stack: u64 = 0,
    parent_tid: u64 = 0,
    child_tid: u64 = 0,
    is_vfork: bool = false,
}

struct LinuxProcess {
    alive: bool = false,
    host_pid: i32 = 0,
    fast_map: u64 = 0,
    bindings: knix_resources::DescriptorBindings = knix_resources::DescriptorBindings {},
    cwd: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH],
    cwd_len: i64 = 1,
    exe: u8[knix_resources::MAX_PATH] = [0; knix_resources::MAX_PATH],
    exe_len: i64 = 0,
    comm: u8[16] = [0; 16],
    umask: u32 = 0x12,
    memory: knix_execution::GuestMemory = knix_execution::GuestMemory {},
    threads: knix_execution::ThreadGroup = knix_execution::ThreadGroup {},
    actions: knix_execution::SignalActions = knix_execution::SignalActions {},
    identities: knix_policy::Credentials[knix_execution::THREAD_LIMIT] = [knix_policy::Credentials {}; knix_execution::THREAD_LIMIT],
    limits: knix_limits::Limits = knix_limits::Limits {},
    pipe_wait: i64[knix_execution::THREAD_LIMIT] = [-1; knix_execution::THREAD_LIMIT],
    ready_wait: i64[knix_execution::THREAD_LIMIT] = [-1; knix_execution::THREAD_LIMIT],
    sock_wait: i64[knix_execution::THREAD_LIMIT] = [-1; knix_execution::THREAD_LIMIT],
    child_wait: ChildWait[knix_execution::THREAD_LIMIT] = [ChildWait {}; knix_execution::THREAD_LIMIT],
    reply_restart: u64[knix_execution::THREAD_LIMIT] = [0; knix_execution::THREAD_LIMIT],
    vfork_wait_slot: i64 = -1,
    vfork_child_slot: i64 = -1,
    vfork_child_pid: i32 = 0,
    previous_slot: i64 = -1,
}

root struct ProcessPool {
    entries: LinuxProcess[>..] = [],
}

fn ensure_slot(pool: ProcessPool&, slot: i64) {
    while pool.entries.len <= slot {
        var p = LinuxProcess {};
        p.cwd[0] = 47;
        pool.entries.push(p);
    }
}

fn active_count(pool: const ProcessPool&) -> i64 {
    var count: i64 = 0;
    for p in pool.entries {
        if p.alive { count += 1; }
    }
    return count;
}

fn is_thread_waiting(proc: const LinuxProcess&, slot: i64) -> bool {
    return proc.pipe_wait[slot] >= 0 || proc.ready_wait[slot] >= 0 ||
           proc.sock_wait[slot] >= 0 || proc.child_wait[slot].active ||
           proc.vfork_wait_slot == slot;
}

fn set_proc_exe(proc: LinuxProcess&, path: const u8[:]) {
    let n = min(path.len, knix_resources::MAX_PATH);
    proc.exe_len = n;
    for i in n { proc.exe[i] = path[i]; }
    var start = path.len;
    while start > 0 && path[start - 1] != 47 { start -= 1; }
    let clen = min(path.len - start, 15);
    for i in 16 { proc.comm[i] = 0; }
    for i in clen { proc.comm[i] = path[start + i]; }
}

fn sync_fs_in(proc: const LinuxProcess&, fs: knix_io::ProcessFs&) {
    fs.cwd.clear();
    if proc.cwd_len <= 0 { fs.cwd.push(47); }
    else { fs.cwd.append(proc.cwd[..proc.cwd_len]); }
    fs.exe_path.clear();
    if proc.exe_len > 0 { fs.exe_path.append(proc.exe[..proc.exe_len]); }
    fs.comm = proc.comm;
    fs.umask = proc.umask;
}

fn sync_fs_out(proc: LinuxProcess&, fs: const knix_io::ProcessFs&) {
    let clen = min(fs.cwd.len, knix_resources::MAX_PATH);
    if clen == 0 {
        proc.cwd[0] = 47;
        proc.cwd_len = 1;
    } else {
        proc.cwd_len = clen;
        for i in clen { proc.cwd[i] = fs.cwd[i]; }
    }
    let elen = min(fs.exe_path.len, knix_resources::MAX_PATH);
    proc.exe_len = elen;
    for i in elen { proc.exe[i] = fs.exe_path[i]; }
    proc.comm = fs.comm;
    proc.umask = fs.umask;
}

fn close_all_fds(proc: LinuxProcess&, table: knix_resources::DescriptorTable&,
                 ro_mounts: knix_ro_mount_io::HostMounts&, sockets: knix_unix_sockets::UnixSockets&) {
    knix_resources::activate_bindings(table, proc.bindings);
    for i in knix_resources::FD_LIMIT {
        let closed, released = knix_resources::close_and_release(table, knix_resources::GuestFd { i });
        if closed { knix_io::release_description_resource(ro_mounts, table, sockets, released); }
    }
    proc.bindings = knix_resources::bindings(table);
}

fn close_cloexec_fds(proc: LinuxProcess&, table: knix_resources::DescriptorTable&,
                     ro_mounts: knix_ro_mount_io::HostMounts&, sockets: knix_unix_sockets::UnixSockets&) {
    knix_resources::activate_bindings(table, proc.bindings);
    for i in knix_resources::FD_LIMIT {
        if table.close_on_exec[i] {
            let closed, released = knix_resources::close_and_release(table, knix_resources::GuestFd { i });
            if closed { knix_io::release_description_resource(ro_mounts, table, sockets, released); }
        }
    }
    proc.bindings = knix_resources::bindings(table);
}

fn stop_workers(proc: LinuxProcess&) {
    for t in proc.threads.entries {
        if t.id != 0 && t.kernel_id > 0 && t.kernel_id != proc.host_pid {
            knix_linux_trace::stop_task(t.kernel_id);
        }
    }
    if proc.host_pid > 0 {
        knix_linux_trace::stop_task(proc.host_pid);
        proc.host_pid = 0;
    }
    if proc.fast_map != 0 {
        knix_linux_startup::unmap_fast(proc.fast_map);
        proc.fast_map = 0;
    }
}

fn reset_actions_on_exec(actions: knix_execution::SignalActions&) {
    for i in 65 {
        if actions.handlers[i] > 1 {
            actions.handlers[i] = 0;
            actions.flags[i] = 0;
            actions.restorers[i] = 0;
            actions.masks[i] = 0;
        }
    }
}

fn read_cstring(pid: i32, memory: const knix_execution::GuestMemory&, addr: u64,
                max_len: i64, out: u8[>..]&) -> i64 {
    out.clear();
    if addr == 0 { return knix_abi::ERR_FAULT; }
    var pos: i64 = 0;
    while pos < max_len {
        let cur = addr + (pos as u64);
        let avail = knix_execution::accessible(memory, knix_execution::GuestAddress { cur }, knix_execution::CAN_READ);
        if avail == 0 { return knix_abi::ERR_FAULT; }
        let step = min(min(avail, 256) as i64, max_len - pos);
        var chunk: u8[256] = [0; 256];
        let got = knix_memory::read(pid, cur, chunk[..step]);
        if got <= 0 { return knix_abi::ERR_FAULT; }
        for i in got {
            if chunk[i] == 0 { return pos + i; }
            out.push(chunk[i]);
        }
        pos += got;
    }
    return knix_abi::ERR_2BIG;
}

fn read_cstr_list(pid: i32, memory: const knix_execution::GuestMemory&, arr_ptr: u64,
                  text_buf: u8[>..]&, starts: i64[>..]&, lens: i64[>..]&) -> i64 {
    text_buf.clear();
    starts.clear();
    lens.clear();
    if arr_ptr == 0 { return 0; }
    var idx: i64 = 0;
    while true {
        if idx > knix_stack::MAX_ARG_COUNT { return knix_abi::ERR_2BIG; }
        let ptr_addr = arr_ptr + ((idx * 8) as u64);
        if knix_execution::accessible(memory, knix_execution::GuestAddress { ptr_addr }, knix_execution::CAN_READ) < 8 {
            return knix_abi::ERR_FAULT;
        }
        var raw: u8[8] = [0; 8];
        if knix_memory::read(pid, ptr_addr, raw[..]) != 8 { return knix_abi::ERR_FAULT; }
        let sptr = knix_elf::le64(raw[..], 0);
        if sptr == 0 { return 0; }
        if idx == knix_stack::MAX_ARG_COUNT { return knix_abi::ERR_2BIG; }
        let rem = knix_stack::MAX_ARG_BYTES - text_buf.len;
        if rem <= 0 { return knix_abi::ERR_2BIG; }
        var item: u8[>..] = [];
        let slen = read_cstring(pid, memory, sptr, rem, item);
        if slen < 0 { return slen; }
        let start = text_buf.len;
        text_buf.append(item[..]);
        starts.push(start);
        lens.push(slen);
        idx += 1;
    }
    return 0;
}

fn read_exec_bytes(files: const knix_resources::VirtualFiles&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                   cwd: const u8[:], raw_path: const u8[:], out_image: u8[>..]&, out_resolved: u8[>..]&) -> i64 {
    out_image.clear();
    out_resolved.clear();
    if raw_path.len == 0 { return knix_abi::ERR_NOENT; }
    if knix_ro_mount_io::has_mounts(ro_mounts) {
        var host_fd: i32 = -1;
        var mount_idx: i64 = -1;
        var st = knix_linux_ro_mounts::HostStat {};
        let rc = knix_ro_mount_io::resolve_open(ro_mounts, cwd, raw_path, true, false,
                                                host_fd, mount_idx, st, out_resolved);
        if rc == 0 {
            defer knix_linux_ro_mounts::close_fd(host_fd);
            // Writable mounts (/work) are strictly noexec.
            if !knix_ro_mount_io::is_read_only(ro_mounts, mount_idx) { return knix_abi::ERR_ACCES; }
            if st.is_dir { return knix_abi::ERR_ACCES; }
            if (st.mode & 0x49) == 0 { return knix_abi::ERR_ACCES; }
            if st.size <= 0 || st.size > (knix_execution::MAX_IMAGE_BYTES as i64) { return knix_abi::ERR_NOEXEC; }
            out_image.resize(st.size, 0);
            var off: i64 = 0;
            while off < st.size {
                let got = knix_linux_ro_mounts::read_at(host_fd, out_image[off..st.size], off);
                if got <= 0 { return knix_abi::ERR_IO; }
                off += got;
            }
            return 0;
        }
        if rc == knix_ro_mount_io::VIRTUAL_ANCESTOR { return knix_abi::ERR_ACCES; }
        if rc < 0 { return rc; }
    }
    var norm: u8[>..] = [];
    if !knix_ro_mount_io::join_and_normalize(cwd, raw_path, norm) { return knix_abi::ERR_NOENT; }
    let entry, status = knix_resources::resolve_path(files, knix_resources::DirectoryId { 0 }, norm[..]);
    if status == .Missing { return knix_abi::ERR_NOENT; }
    if status == .NotDirectory { return knix_abi::ERR_NOTDIR; }
    if entry.kind != .File { return knix_abi::ERR_ACCES; }
    let id = knix_resources::FileId { entry.resource };
    let sz = knix_resources::file_size(files, id);
    if sz <= 0 || sz > (knix_execution::MAX_IMAGE_BYTES as i64) { return knix_abi::ERR_NOEXEC; }
    out_image.append(knix_resources::file_bytes(files, id, 0, sz));
    out_resolved.append(norm[..]);
    return 0;
}

fn parse_shebang(image: const u8[:], interp: u8[>..]&, opt_arg: u8[>..]&) -> bool {
    interp.clear();
    opt_arg.clear();
    if image.len < 2 || image[0] != 35 || image[1] != 33 { return false; }
    var end: i64 = 2;
    let lim = min(image.len, 256);
    while end < lim && image[end] != 10 && image[end] != 0 { end += 1; }
    while end > 2 && (image[end - 1] == 13 || image[end - 1] == 32 || image[end - 1] == 9) { end -= 1; }
    var i: i64 = 2;
    while i < end && (image[i] == 32 || image[i] == 9) { i += 1; }
    if i >= end { return false; }
    let istart = i;
    while i < end && image[i] != 32 && image[i] != 9 { i += 1; }
    interp.append(image[istart..i]);
    while i < end && (image[i] == 32 || image[i] == 9) { i += 1; }
    if i < end { opt_arg.append(image[i..end]); }
    return interp.len > 0;
}

fn load_exec_image(files: const knix_resources::VirtualFiles&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                   cwd: const u8[:], raw_path: const u8[:],
                   arg_text: u8[>..]&, arg_starts: i64[>..]&, arg_lens: i64[>..]&,
                   out_image: u8[>..]&, out_resolved: u8[>..]&) -> i64 {
    var cur_path: u8[>..] = [];
    cur_path.append(raw_path);
    for depth in 4 {
        let rc = read_exec_bytes(files, ro_mounts, cwd, cur_path[..], out_image, out_resolved);
        if rc < 0 { return rc; }
        var interp: u8[>..] = [];
        var opt_arg: u8[>..] = [];
        if !parse_shebang(out_image[..], interp, opt_arg) { return 0; }
        if depth == 3 { return knix_abi::ERR_LOOP; }
        var next_text: u8[>..] = [];
        var next_starts: i64[>..] = [];
        var next_lens: i64[>..] = [];
        next_starts.push(0);
        next_lens.push(interp.len);
        next_text.append(interp[..]);
        if opt_arg.len > 0 {
            next_starts.push(next_text.len);
            next_lens.push(opt_arg.len);
            next_text.append(opt_arg[..]);
        }
        next_starts.push(next_text.len);
        next_lens.push(cur_path.len);
        next_text.append(cur_path[..]);
        for j in 1..arg_starts.len {
            next_starts.push(next_text.len);
            next_lens.push(arg_lens[j]);
            next_text.append(arg_text[arg_starts[j]..arg_starts[j] + arg_lens[j]]);
        }
        arg_text.clear();
        arg_text.append(next_text[..]);
        arg_starts.clear();
        for s in next_starts { arg_starts.push(s); }
        arg_lens.clear();
        for l in next_lens { arg_lens.push(l); }
        cur_path.clear();
        cur_path.append(interp[..]);
    }
    return knix_abi::ERR_LOOP;
}

fn is_process_clone(pid: i32, memory: const knix_execution::GuestMemory&, frame: const u64[:],
                    out_req: ProcessClone&) -> i64, bool {
    out_req = ProcessClone {};
    let call = frame[0];
    if call == knix_abi::SYS_FORK {
        out_req.flags = 17;
        return 0, true;
    }
    if call == knix_abi::SYS_VFORK {
        out_req.flags = CLONE_VM | CLONE_VFORK | 17;
        out_req.is_vfork = true;
        return 0, true;
    }
    if call == knix_abi::SYS_CLONE {
        let flags = frame[1];
        if (flags & CLONE_THREAD) != 0 { return 0, false; }
        let allowed = 0xff | CLONE_VM | CLONE_VFORK | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
        if (flags & ~allowed) != 0 { return knix_abi::ERR_INVAL, true; }
        if (flags & CLONE_VM) != 0 && (flags & CLONE_VFORK) == 0 { return knix_abi::ERR_INVAL, true; }
        out_req = ProcessClone {
            flags: flags,
            stack: frame[2],
            parent_tid: frame[3],
            child_tid: frame[4],
            is_vfork: (flags & CLONE_VFORK) != 0,
        };
    } else if call == knix_abi::SYS_CLONE3 {
        let read = fn[pid: i32](address: u64, bytes: u8[:]) -> i64 { return knix_memory::read(pid, address, bytes); };
        let args, status = knix_threads::read_clone3(memory, frame[1], frame[2], read);
        if status < 0 { return 0, false; }
        if (args.flags & CLONE_THREAD) != 0 { return 0, false; }
        let allowed = CLONE_VM | CLONE_VFORK | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
        if (args.flags & ~allowed) != 0 || args.set_tid != 0 || args.set_tid_size != 0 || args.cgroup != 0 {
            return knix_abi::ERR_INVAL, true;
        }
        if (args.flags & CLONE_VM) != 0 && (args.flags & CLONE_VFORK) == 0 { return knix_abi::ERR_INVAL, true; }
        let sp, valid = knix_threads::stack_pointer(args);
        if !valid { return knix_abi::ERR_INVAL, true; }
        out_req = ProcessClone {
            flags: args.flags | (args.exit_signal & 0xff),
            stack: sp,
            parent_tid: args.parent_tid,
            child_tid: args.child_tid,
            is_vfork: (args.flags & CLONE_VFORK) != 0,
        };
    } else {
        return 0, false;
    }

    if out_req.stack != 0 && (out_req.stack >= knix_execution::USER_END ||
       knix_execution::accessible(memory, knix_execution::GuestAddress { out_req.stack - 1 }, knix_execution::CAN_WRITE) == 0) {
        return knix_abi::ERR_FAULT, true;
    }
    if (out_req.flags & CLONE_PARENT_SETTID) != 0 &&
       knix_execution::accessible(memory, knix_execution::GuestAddress { out_req.parent_tid }, knix_execution::CAN_WRITE) < 4 {
        return knix_abi::ERR_FAULT, true;
    }
    if (out_req.flags & (CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID)) != 0 &&
       knix_execution::accessible(memory, knix_execution::GuestAddress { out_req.child_tid }, knix_execution::CAN_WRITE) < 4 {
        return knix_abi::ERR_FAULT, true;
    }
    return 0, true;
}

fn matches_child(entry: knix_execution::ProcessEntry, parent_pid: i32, sel: knix_execution::ProcessSelector) -> bool {
    if entry.pid == 0 || entry.parent != parent_pid { return false; }
    if sel.kind == .Any { return true; }
    if sel.kind == .Id { return (entry.pid as i64) == sel.id; }
    if sel.kind == .Group { return (entry.pgid as i64) == sel.id; }
    return false;
}

fn write_zero_rusage(pid: i32, memory: const knix_execution::GuestMemory&, addr: u64) -> i64 {
    if addr == 0 { return 0; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < 144 {
        return knix_abi::ERR_FAULT;
    }
    let zeros: u8[144] = [0; 144];
    return if knix_memory::write(pid, addr, zeros[..]) == 144 { 0 } else { knix_abi::ERR_FAULT };
}

// Returns >= 0 on completion, -4096 if must wait, negative errno on error.
fn try_reap(pid: i32, memory: const knix_execution::GuestMemory&, registry: knix_execution::ProcessRegistry&,
            parent_idx: i64, caller_uid: u32, wait: const ChildWait&) -> i64 {
    let parent_vpid = registry.entries[parent_idx].pid;
    var has_any = false;
    var ready_idx: i64 = -1;
    for i in 1..knix_execution::PROCESS_LIMIT {
        let e = registry.entries[i];
        if !matches_child(e, parent_vpid, wait.selector) { continue; }
        has_any = true;
        if e.exited { ready_idx = i; break; }
    }
    if !has_any { return knix_abi::ERR_CHILD; }
    if ready_idx < 0 {
        if (wait.options & WNOHANG) != 0 {
            if wait.is_waitid && wait.status_addr != 0 {
                if knix_execution::accessible(memory, knix_execution::GuestAddress { wait.status_addr }, knix_execution::CAN_WRITE) < 128 {
                    return knix_abi::ERR_FAULT;
                }
                let zeros: u8[128] = [0; 128];
                if knix_memory::write(pid, wait.status_addr, zeros[..]) != 128 { return knix_abi::ERR_FAULT; }
            }
            return 0;
        }
        return -4096;
    }
    let child = registry.entries[ready_idx];
    if wait.is_waitid {
        if wait.status_addr != 0 {
            if knix_execution::accessible(memory, knix_execution::GuestAddress { wait.status_addr }, knix_execution::CAN_WRITE) < 128 {
                return knix_abi::ERR_FAULT;
            }
            var info: u8[128] = [0; 128];
            knix_stat::put_field(info[..], 0, 17, 4);
            knix_stat::put_field(info[..], 8, (if child.status.signaled { CLD_KILLED } else { CLD_EXITED }) as u64, 4);
            knix_stat::put_field(info[..], 16, child.pid as! u64, 4);
            knix_stat::put_field(info[..], 20, caller_uid as u64, 4);
            knix_stat::put_field(info[..], 24, child.status.value as u64, 4);
            if knix_memory::write(pid, wait.status_addr, info[..]) != 128 { return knix_abi::ERR_FAULT; }
        }
        let rrc = write_zero_rusage(pid, memory, wait.rusage_addr);
        if rrc < 0 { return rrc; }
        if (wait.options & WNOWAIT) == 0 { registry.entries[ready_idx] = knix_execution::ProcessEntry {}; }
        return 0;
    }
    if wait.status_addr != 0 {
        if knix_execution::accessible(memory, knix_execution::GuestAddress { wait.status_addr }, knix_execution::CAN_WRITE) < 4 {
            return knix_abi::ERR_FAULT;
        }
        var wraw: u8[4] = [0; 4];
        knix_stat::put_field(wraw[..], 0, knix_execution::wait_status(child.status) as u64, 4);
        if knix_memory::write(pid, wait.status_addr, wraw[..]) != 4 { return knix_abi::ERR_FAULT; }
    }
    let rrc = write_zero_rusage(pid, memory, wait.rusage_addr);
    if rrc < 0 { return rrc; }
    let reaped = child.pid as i64;
    registry.entries[ready_idx] = knix_execution::ProcessEntry {};
    return reaped;
}

fn submit_wait(pid: i32, memory: const knix_execution::GuestMemory&, registry: knix_execution::ProcessRegistry&,
               proc: LinuxProcess&, proc_idx: i64, tslot: i64, call: u64, frame: const u64[:]) -> i64, bool {
    var w = ChildWait { active: true, syscall_op: call };
    if call == knix_abi::SYS_WAIT4 {
        let opts = frame[3] & 0xffffffff;
        if (opts & ~(WNOHANG | WUNTRACED | WCONTINUED)) != 0 { return knix_abi::ERR_INVAL, false; }
        w.selector = knix_execution::select_process_id(registry.entries[proc_idx], (frame[1] & 0xffffffff) as! i32);
        w.options = opts;
        w.status_addr = frame[2];
        w.rusage_addr = frame[4];
    } else {
        let idtype = frame[1] & 0xffffffff;
        let id = (frame[2] & 0xffffffff) as! i32;
        let opts = frame[4] & 0xffffffff;
        if (opts & ~(WNOHANG | WUNTRACED | WEXITED | WCONTINUED | WNOWAIT)) != 0 ||
           (opts & (WUNTRACED | WEXITED | WCONTINUED)) == 0 { return knix_abi::ERR_INVAL, false; }
        if idtype == P_ALL { w.selector = knix_execution::ProcessSelector { .Any, 0 }; }
        else if idtype == P_PID { w.selector = knix_execution::ProcessSelector { .Id, id as i64 }; }
        else if idtype == P_PGID { w.selector = knix_execution::ProcessSelector { .Group, id as i64 }; }
        else { return knix_abi::ERR_INVAL, false; }
        w.is_waitid = true;
        w.options = opts;
        w.status_addr = frame[3];
        w.rusage_addr = frame[5];
    }
    let res = try_reap(pid, memory, registry, proc_idx, proc.identities[tslot].user.real, w);
    if res == -4096 {
        proc.child_wait[tslot] = w;
        return 0, true;
    }
    return res, false;
}

fn wake_child_waiters(registry: knix_execution::ProcessRegistry&, proc: LinuxProcess&, proc_idx: i64) -> i32 {
    for tslot in knix_execution::THREAD_LIMIT {
        if !proc.child_wait[tslot].active || proc.threads.entries[tslot].id == 0 { continue; }
        let target = proc.threads.entries[tslot].kernel_id;
        let res = try_reap(target, proc.memory, registry, proc_idx, proc.identities[tslot].user.real, proc.child_wait[tslot]);
        if res != -4096 {
            proc.child_wait[tslot] = ChildWait {};
            proc.threads.entries[tslot].reply = res;
            proc.threads.entries[tslot].reply_pending = true;
            proc.reply_restart[tslot] = 0;
            continue;
        }
        var pending: u64 = 0;
        let st = knix_linux_signal::pending(target, 0, pending);
        if st < 0 { return st; }
        var sig = knix_execution::interrupting_signal(proc.actions, pending);
        if sig == 0 {
            let sh = knix_linux_signal::pending(target, 1, pending);
            if sh < 0 { return sh; }
            sig = knix_execution::interrupting_signal(proc.actions, pending);
        }
        if sig != 0 {
            let op = proc.child_wait[tslot].syscall_op;
            proc.child_wait[tslot] = ChildWait {};
            if (proc.actions.flags[sig] & knix_execution::RESTART) != 0 {
                proc.threads.entries[tslot].reply = knix_abi::RESTART_SYSCALL;
                proc.reply_restart[tslot] = op;
            } else {
                proc.threads.entries[tslot].reply = knix_abi::ERR_INTR;
                proc.reply_restart[tslot] = 0;
            }
            proc.threads.entries[tslot].reply_pending = true;
        }
    }
    return 0;
}

fn wake_vfork_parent(pool: ProcessPool&, child_idx: i64) {
    for p_idx in pool.entries.len {
        let p: LinuxProcess& = pool.entries[p_idx];
        if p.alive && p.vfork_wait_slot >= 0 && p.vfork_child_slot == child_idx {
            let tslot = p.vfork_wait_slot;
            let reply_pid = p.vfork_child_pid;
            p.vfork_wait_slot = -1;
            p.vfork_child_slot = -1;
            p.vfork_child_pid = 0;
            if p.threads.entries[tslot].id != 0 {
                p.threads.entries[tslot].reply = reply_pid as i64;
                p.threads.entries[tslot].reply_pending = true;
                p.reply_restart[tslot] = 0;
            }
        }
    }
}

fn finish_child_process(registry: knix_execution::ProcessRegistry&, pool: ProcessPool&,
                        child_idx: i64, status: knix_execution::ProcessExit,
                        table: knix_resources::DescriptorTable&, ro_mounts: knix_ro_mount_io::HostMounts&,
                        sockets: knix_unix_sockets::UnixSockets&) {
    let child: LinuxProcess& = pool.entries[child_idx];
    close_all_fds(child, table, ro_mounts, sockets);
    stop_workers(child);
    child.alive = false;
    let parent_vpid = registry.entries[child_idx].parent;
    knix_execution::exit_child(registry, child_idx, status);
    wake_vfork_parent(pool, child_idx);
    let parent_idx = knix_execution::process_slot(registry, parent_vpid);
    if parent_idx >= 0 && parent_idx < pool.entries.len && pool.entries[parent_idx].alive {
        let p_act = pool.entries[parent_idx].actions;
        let auto_reap = p_act.handlers[17] == 1 || (p_act.flags[17] & knix_execution::NO_CHILD_WAIT) != 0;
        if auto_reap {
            registry.entries[child_idx] = knix_execution::ProcessEntry {};
        } else if p_act.handlers[17] > 1 {
            knix_linux_signal::send(pool.entries[parent_idx].host_pid, 0, 17);
        }
    }
}

fn handle_kill(registry: const knix_execution::ProcessRegistry&, pool: const ProcessPool&,
               sender_idx: i64, target_raw: u64, sig_raw: u64) -> i64 {
    let target = (target_raw & 0xffffffff) as! i32;
    let sig = sig_raw & 0xffffffff;
    if sig > knix_execution::SIGNAL_COUNT || sig == knix_execution::SIG_STOP { return knix_abi::ERR_INVAL; }
    let caller = registry.entries[sender_idx];
    var matched = false;
    for i in pool.entries.len {
        let entry = registry.entries[i];
        if entry.pid == 0 || entry.exited || !pool.entries[i].alive { continue; }
        let hit = if target > 0 { entry.pid == target }
                  else if target == 0 { entry.pgid == caller.pgid }
                  else if target == -1 { entry.pid != knix_execution::INIT_PID && entry.pid != caller.pid }
                  else { entry.pgid == -target };
        if !hit { continue; }
        matched = true;
        if sig != 0 {
            knix_linux_signal::send(pool.entries[i].host_pid, 0, sig as i32);
        }
    }
    return if matched { 0 } else { knix_abi::ERR_SRCH };
}

fn process_error_code(err: knix_execution::ProcessError) -> i64 {
    if err == .None { return 0; }
    if err == .Invalid { return knix_abi::ERR_INVAL; }
    if err == .Missing { return knix_abi::ERR_SRCH; }
    if err == .ChildExecuted { return knix_abi::ERR_ACCES; }
    return knix_abi::ERR_PERM;
}
