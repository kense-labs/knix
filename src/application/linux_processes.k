import std;
import os;
import application.file_calls;
import application.guest_io;
import application.guest_memory;
import application.linux_pipes;
import application.linux_timers;
import application.ro_mount_io;
import application.thread_calls;
import domain.execution.address_space;
import domain.execution.cpu_time;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.resource_limits;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import domain.policy.credentials;
import domain.resources.descriptor_table;
import domain.resources.file_locks;
import domain.resources.unix_sockets;
import domain.resources.virtual_files;
import platform.linux_ptrace;
import platform.linux_ro_mounts;
import platform.linux_signal;
import platform.linux_startup;
import platform.linux_trace;
import shim.elf64;
import shim.initial_stack;
import shim.linux_cpu_time;
import shim.linux_stat;
import shim.linux_x86_64.process;
import shim.linux_x86_64.signal_frame;
import shim.linux_x86_64.syscall;

namespace knix_linux_procs;

let WNOHANG: u64 = knix_process_abi::WNOHANG;
let WUNTRACED: u64 = knix_process_abi::WSTOPPED;
let WEXITED: u64 = knix_process_abi::WEXITED;
let WCONTINUED: u64 = knix_process_abi::WCONTINUED;
let WNOWAIT: u64 = knix_process_abi::WNOWAIT;

let P_ALL: u64 = knix_process_abi::P_ALL;
let P_PID: u64 = knix_process_abi::P_PID;
let P_PGID: u64 = knix_process_abi::P_PGID;
let P_PIDFD: u64 = knix_process_abi::P_PIDFD;

let CLD_EXITED: u32 = knix_process_abi::CLD_EXITED;
let CLD_KILLED: u32 = knix_process_abi::CLD_KILLED;
let CLD_STOPPED: u32 = knix_process_abi::CLD_STOPPED;
let CLD_CONTINUED: u32 = knix_process_abi::CLD_CONTINUED;

let CLONE_VM: u64 = 0x100;
let CLONE_PIDFD: u64 = knix_process_abi::CLONE_PIDFD;
let CLONE_VFORK: u64 = 0x4000;
let CLONE_THREAD: u64 = 0x10000;
let CLONE_PARENT_SETTID: u64 = 0x100000;
let CLONE_CHILD_CLEARTID: u64 = 0x200000;
let CLONE_CHILD_SETTID: u64 = 0x01000000;

struct ChildWait {
    active: bool = false,
    is_waitid: bool = false,
    nonblocking: bool = false,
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
    pidfd: u64 = 0,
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
    accept_wait: i64[knix_execution::THREAD_LIMIT] = [-1; knix_execution::THREAD_LIMIT],
    child_wait: ChildWait[knix_execution::THREAD_LIMIT] = [ChildWait {}; knix_execution::THREAD_LIMIT],
    lock_wait: knix_file_locks::LockWait[knix_execution::THREAD_LIMIT] = [knix_file_locks::LockWait {}; knix_execution::THREAD_LIMIT],
    reply_restart: u64[knix_execution::THREAD_LIMIT] = [0; knix_execution::THREAD_LIMIT],
    vfork_wait_slot: i64 = -1,
    vfork_child_slot: i64 = -1,
    vfork_child_pid: i32 = 0,
    previous_slot: i64 = -1,
    exited_threads_cpu: knix_execution::CpuTime = knix_execution::CpuTime {},
    children_cpu: knix_execution::CpuTime = knix_execution::CpuTime {},
    final_cpu: knix_execution::CpuTime = knix_execution::CpuTime {},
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
           proc.sock_wait[slot] >= 0 || proc.accept_wait[slot] >= 0 || proc.child_wait[slot].active ||
           proc.lock_wait[slot].active || proc.vfork_wait_slot == slot;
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
                     ro_mounts: knix_ro_mount_io::HostMounts&, sockets: knix_unix_sockets::UnixSockets&,
                     owner_pid: i32 = 0) {
    knix_resources::activate_bindings(table, proc.bindings);
    for i in knix_resources::FD_LIMIT {
        if table.close_on_exec[i] {
            let gfd = knix_resources::GuestFd { i };
            let prev_desc, had_prev = knix_resources::describe(table, gfd);
            let closed, released = knix_resources::close_and_release(table, gfd);
            if closed {
                if had_prev { knix_io::release_posix_close(ro_mounts, prev_desc, owner_pid); }
                knix_io::release_description_resource(ro_mounts, table, sockets, released);
            }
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
            if st.size <= 0 || st.size > knix_execution::MAX_IMAGE_BYTES { return knix_abi::ERR_NOEXEC; }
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
    // NOT_MOUNTED may leave a path in out_resolved. Normalize into the same
    // buffer so the snapshot fallback records the executable exactly once.
    if !knix_ro_mount_io::join_and_normalize(cwd, raw_path, out_resolved) { return knix_abi::ERR_NOENT; }
    let entry, status = knix_resources::resolve_path(files, knix_resources::DirectoryId { 0 }, out_resolved[..]);
    if status == .Missing { return knix_abi::ERR_NOENT; }
    if status == .NotDirectory { return knix_abi::ERR_NOTDIR; }
    if entry.kind != .File { return knix_abi::ERR_ACCES; }
    let id = knix_resources::FileId { entry.resource };
    let sz = knix_resources::file_size(files, id);
    if sz <= 0 || sz > knix_execution::MAX_IMAGE_BYTES { return knix_abi::ERR_NOEXEC; }
    out_image.append(knix_resources::file_bytes(files, id, 0, sz));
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
        let allowed = 0xff | CLONE_VM | CLONE_VFORK | CLONE_PIDFD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
        if (flags & ~allowed) != 0 { return knix_abi::ERR_INVAL, true; }
        if (flags & CLONE_VM) != 0 && (flags & CLONE_VFORK) == 0 { return knix_abi::ERR_INVAL, true; }
        if (flags & CLONE_PIDFD) != 0 && (flags & CLONE_PARENT_SETTID) != 0 { return knix_abi::ERR_INVAL, true; }
        out_req = ProcessClone {
            flags: flags,
            stack: frame[2],
            parent_tid: frame[3],
            child_tid: frame[4],
            pidfd: if (flags & CLONE_PIDFD) != 0 { frame[3] } else { 0 },
            is_vfork: (flags & CLONE_VFORK) != 0,
        };
    } else if call == knix_abi::SYS_CLONE3 {
        let read = fn[pid: i32](address: u64, bytes: u8[:]) -> i64 { return knix_memory::read(pid, address, bytes); };
        let args, status = knix_threads::read_clone3(memory, frame[1], frame[2], read);
        if status < 0 { return 0, false; }
        if (args.flags & CLONE_THREAD) != 0 { return 0, false; }
        let allowed = CLONE_VM | CLONE_VFORK | CLONE_PIDFD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
        if (args.flags & ~allowed) != 0 || args.set_tid != 0 || args.set_tid_size != 0 || args.cgroup != 0 {
            return knix_abi::ERR_INVAL, true;
        }
        if (args.flags & CLONE_VM) != 0 && (args.flags & CLONE_VFORK) == 0 { return knix_abi::ERR_INVAL, true; }
        if (args.flags & CLONE_PIDFD) != 0 && (args.flags & CLONE_PARENT_SETTID) != 0 && args.pidfd == args.parent_tid {
            return knix_abi::ERR_INVAL, true;
        }
        let sp, valid = knix_threads::stack_pointer(args);
        if !valid { return knix_abi::ERR_INVAL, true; }
        out_req = ProcessClone {
            flags: args.flags | (args.exit_signal & 0xff),
            stack: sp,
            parent_tid: args.parent_tid,
            child_tid: args.child_tid,
            pidfd: if (args.flags & CLONE_PIDFD) != 0 { args.pidfd } else { 0 },
            is_vfork: (args.flags & CLONE_VFORK) != 0,
        };
    } else {
        return 0, false;
    }

    if out_req.stack != 0 && (out_req.stack >= knix_execution::USER_END ||
       knix_execution::accessible(memory, knix_execution::GuestAddress { out_req.stack - 1 }, knix_execution::CAN_WRITE) == 0) {
        return knix_abi::ERR_FAULT, true;
    }
    if (out_req.flags & CLONE_PIDFD) != 0 &&
       (out_req.pidfd == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { out_req.pidfd }, knix_execution::CAN_WRITE) < 4) {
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
    if sel.kind == .Id { return entry.pid == sel.id; }
    if sel.kind == .Group { return entry.pgid == sel.id; }
    return false;
}

fn sample_thread_cpu(host_pid: i32, ktid: i32) -> knix_execution::CpuTime {
    return knix_execution::CpuTime { user_ns: knix_linux_trace::read_thread_cpu_ns(host_pid, ktid), system_ns: 0 };
}

fn sample_process_cpu(proc: const LinuxProcess&) -> knix_execution::CpuTime {
    var total = proc.exited_threads_cpu;
    for t in proc.threads.entries {
        if t.id != 0 && t.kernel_id > 0 {
            total = knix_execution::sum_cpu(total, sample_thread_cpu(proc.host_pid, t.kernel_id));
        }
    }
    return total;
}

fn snapshot_thread_cpu(proc: LinuxProcess&, ktid: i32) {
    proc.exited_threads_cpu = knix_execution::sum_cpu(proc.exited_threads_cpu, sample_thread_cpu(proc.host_pid, ktid));
}

fn write_rusage_record(pid: i32, memory: const knix_execution::GuestMemory&, addr: u64,
                       cpu: knix_execution::CpuTime) -> i64 {
    if addr == 0 { return 0; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < 144 {
        return knix_abi::ERR_FAULT;
    }
    let words = knix_cpu_abi::rusage(cpu);
    var raw: u8[144] = [0; 144];
    for i in knix_cpu_abi::RUSAGE_WORDS {
        knix_stat::put_field(raw[..], i * 8, words[i], 8);
    }
    return if knix_memory::write(pid, addr, raw[..]) == 144 { 0 } else { knix_abi::ERR_FAULT };
}

// Returns >= 0 on completion, -4096 if must wait, negative errno on error.
fn write_waitid_info(pid: i32, memory: const knix_execution::GuestMemory&, addr: u64,
                     signo: u32, code: u32, cpid: i32, uid: u32, status: u32) -> i64 {
    if addr == 0 { return 0; }
    if knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < 28 {
        return knix_abi::ERR_FAULT;
    }
    var head: u8[12] = [0; 12];
    var body: u8[12] = [0; 12];
    knix_stat::put_field(head[..], 0, signo, 4);
    knix_stat::put_field(head[..], 8, code, 4);
    knix_stat::put_field(body[..], 0, cpid as! u64, 4);
    knix_stat::put_field(body[..], 4, uid, 4);
    knix_stat::put_field(body[..], 8, status, 4);
    if knix_memory::write(pid, addr, head[..]) != 12 ||
       knix_memory::write(pid, addr + 16, body[..]) != 12 { return knix_abi::ERR_FAULT; }
    return 0;
}

fn try_reap(pid: i32, memory: const knix_execution::GuestMemory&, registry: knix_execution::ProcessRegistry&,
            pool: ProcessPool&, table: knix_resources::DescriptorTable&, parent_idx: i64,
            caller_uid: u32, wait: const ChildWait&) -> i64 {
    let parent_vpid = registry.entries[parent_idx].pid;
    let exited_opt = if wait.is_waitid { (wait.options & WEXITED) != 0 } else { true };
    let ready_idx, event, has_any = knix_execution::find_child(registry, parent_vpid, wait.selector,
                                                               (wait.options & WUNTRACED) != 0,
                                                               (wait.options & WCONTINUED) != 0, exited_opt);
    if !has_any {
        if wait.is_waitid {
            let wrc = write_waitid_info(pid, memory, wait.status_addr, 0, 0, 0, 0, 0);
            if wrc < 0 { return wrc; }
        }
        return knix_abi::ERR_CHILD;
    }
    if ready_idx < 0 {
        if (wait.options & WNOHANG) != 0 || wait.nonblocking {
            if wait.is_waitid {
                let wrc = write_waitid_info(pid, memory, wait.status_addr, 0, 0, 0, 0, 0);
                if wrc < 0 { return wrc; }
            }
            return if (wait.options & WNOHANG) != 0 { 0 } else { knix_abi::ERR_AGAIN };
        }
        return -4096;
    }
    let child = registry.entries[ready_idx];
    let child_usage = if event == .Exited { pool.entries[ready_idx].final_cpu }
                      else { knix_execution::sum_cpu(sample_process_cpu(pool.entries[ready_idx]), pool.entries[ready_idx].children_cpu) };
    if wait.is_waitid {
        if (wait.options & WNOWAIT) == 0 {
            if event == .Exited {
                pool.entries[parent_idx].children_cpu = knix_execution::sum_cpu(pool.entries[parent_idx].children_cpu, child_usage);
                knix_resources::set_pidfd_state(table, child.pid, .Reaped);
            }
            knix_execution::collect_child(registry, ready_idx, event);
        }
        let code = if event == .Stopped { CLD_STOPPED }
                   else if event == .Continued { CLD_CONTINUED }
                   else if child.status.signaled { CLD_KILLED } else { CLD_EXITED };
        let st_val = if event == .Stopped { child.stop_report }
                     else if event == .Continued { knix_execution::SIG_CONT as u32 }
                     else { child.status.value };
        let irc = write_waitid_info(pid, memory, wait.status_addr, 17, code, child.pid, caller_uid, st_val);
        if irc < 0 { return irc; }
        let rrc = write_rusage_record(pid, memory, wait.rusage_addr, child_usage);
        return if rrc < 0 { rrc } else { 0 };
    }
    if wait.status_addr != 0 {
        if knix_execution::accessible(memory, knix_execution::GuestAddress { wait.status_addr }, knix_execution::CAN_WRITE) < 4 {
            return knix_abi::ERR_FAULT;
        }
        var wraw: u8[4] = [0; 4];
        knix_stat::put_field(wraw[..], 0, knix_execution::child_wait_status(child, event), 4);
        if knix_memory::write(pid, wait.status_addr, wraw[..]) != 4 { return knix_abi::ERR_FAULT; }
    }
    let reaped = child.pid as i64;
    if event == .Exited {
        pool.entries[parent_idx].children_cpu = knix_execution::sum_cpu(pool.entries[parent_idx].children_cpu, child_usage);
        knix_resources::set_pidfd_state(table, child.pid, .Reaped);
    }
    knix_execution::collect_child(registry, ready_idx, event);
    let rrc = write_rusage_record(pid, memory, wait.rusage_addr, child_usage);
    return if rrc < 0 { rrc } else { reaped };
}

fn submit_wait(pid: i32, memory: const knix_execution::GuestMemory&, registry: knix_execution::ProcessRegistry&,
               pool: ProcessPool&, table: knix_resources::DescriptorTable&, proc_idx: i64, tslot: i64,
               call: u64, frame: const u64[:]) -> i64, bool {
    var w = ChildWait { active: true, syscall_op: call };
    if call == knix_abi::SYS_WAIT4 {
        let opts = frame[3] & 0xffffffff;
        if (opts & ~knix_process_abi::WAIT4_OPTIONS) != 0 { return knix_abi::ERR_INVAL, false; }
        w.selector = knix_execution::select_process_id(registry.entries[proc_idx], (frame[1] & 0xffffffff) as! i32);
        w.options = opts;
        w.status_addr = frame[2];
        w.rusage_addr = frame[4];
    } else {
        let idtype = frame[1] & 0xffffffff;
        let id = (frame[2] & 0xffffffff) as! i32;
        let opts = frame[4] & 0xffffffff;
        if (opts & ~knix_process_abi::WAITID_OPTIONS) != 0 ||
           (opts & knix_process_abi::WAITID_EVENTS) == 0 { return knix_abi::ERR_INVAL, false; }
        if idtype == P_ALL { w.selector = knix_execution::ProcessSelector { .Any, 0 }; }
        else if idtype == P_PID && id > 0 { w.selector = knix_execution::ProcessSelector { .Id, id }; }
        else if idtype == P_PGID && id >= 0 {
            let pg = if id == 0 { registry.entries[proc_idx].pgid } else { id };
            w.selector = knix_execution::ProcessSelector { .Group, pg };
        } else if idtype == P_PIDFD && id >= 0 {
            let file, found = knix_resources::describe(table, knix_resources::GuestFd { id });
            if !found || file.kind != .PidFd { return knix_abi::ERR_BADF, false; }
            w.selector = knix_execution::ProcessSelector { .Id, file.resource };
            w.nonblocking = (file.status_flags & knix_io::O_NONBLOCK) != 0;
        } else {
            let irc = write_waitid_info(pid, memory, frame[3], 0, 0, 0, 0, 0);
            return (if irc < 0 { irc } else { knix_abi::ERR_INVAL }), false;
        }
        w.is_waitid = true;
        w.options = opts;
        w.status_addr = frame[3];
        w.rusage_addr = frame[5];
    }
    let res = try_reap(pid, memory, registry, pool, table, proc_idx, pool.entries[proc_idx].identities[tslot].user.real, w);
    if res == -4096 {
        pool.entries[proc_idx].child_wait[tslot] = w;
        return 0, true;
    }
    return res, false;
}

fn wake_child_waiters(registry: knix_execution::ProcessRegistry&, pool: ProcessPool&,
                      table: knix_resources::DescriptorTable&, proc_idx: i64) -> i32 {
    for tslot in knix_execution::THREAD_LIMIT {
        if !pool.entries[proc_idx].child_wait[tslot].active || pool.entries[proc_idx].threads.entries[tslot].id == 0 { continue; }
        let target = pool.entries[proc_idx].threads.entries[tslot].kernel_id;
        let wait = pool.entries[proc_idx].child_wait[tslot];
        let res = try_reap(target, pool.entries[proc_idx].memory, registry, pool, table, proc_idx,
                           pool.entries[proc_idx].identities[tslot].user.real, wait);
        if res != -4096 {
            pool.entries[proc_idx].child_wait[tslot] = ChildWait {};
            pool.entries[proc_idx].threads.entries[tslot].reply = res;
            pool.entries[proc_idx].threads.entries[tslot].reply_pending = true;
            pool.entries[proc_idx].reply_restart[tslot] = 0;
            continue;
        }
        var pending: u64 = 0;
        let st = knix_linux_signal::pending(target, 0, pending);
        if st < 0 { return st; }
        var sig = knix_execution::interrupting_signal(pool.entries[proc_idx].actions, pending);
        if sig == 0 {
            let sh = knix_linux_signal::pending(target, 1, pending);
            if sh < 0 { return sh; }
            sig = knix_execution::interrupting_signal(pool.entries[proc_idx].actions, pending);
        }
        if sig != 0 {
            let op = pool.entries[proc_idx].child_wait[tslot].syscall_op;
            pool.entries[proc_idx].child_wait[tslot] = ChildWait {};
            if (pool.entries[proc_idx].actions.flags[sig] & knix_execution::RESTART) != 0 {
                pool.entries[proc_idx].threads.entries[tslot].reply = knix_abi::RESTART_SYSCALL;
                pool.entries[proc_idx].reply_restart[tslot] = op;
            } else {
                pool.entries[proc_idx].threads.entries[tslot].reply = knix_abi::ERR_INTR;
                pool.entries[proc_idx].reply_restart[tslot] = 0;
            }
            pool.entries[proc_idx].threads.entries[tslot].reply_pending = true;
        }
    }
    return 0;
}

fn wake_lock_waiters(pool: ProcessPool&, locks: knix_file_locks::FileLockTable&, proc_idx: i64) -> i32 {
    for tslot in knix_execution::THREAD_LIMIT {
        if !pool.entries[proc_idx].lock_wait[tslot].active || pool.entries[proc_idx].threads.entries[tslot].id == 0 { continue; }
        let wait = pool.entries[proc_idx].lock_wait[tslot];
        let res = knix_file_locks::try_acquire_wait(locks, wait);
        if res != knix_file_locks::WAIT {
            pool.entries[proc_idx].lock_wait[tslot] = knix_file_locks::LockWait {};
            pool.entries[proc_idx].threads.entries[tslot].reply = res;
            pool.entries[proc_idx].threads.entries[tslot].reply_pending = true;
            pool.entries[proc_idx].reply_restart[tslot] = 0;
            continue;
        }
        let target = pool.entries[proc_idx].threads.entries[tslot].kernel_id;
        var pending: u64 = 0;
        let st = knix_linux_signal::pending(target, 0, pending);
        if st < 0 { return st; }
        var sig = knix_execution::interrupting_signal(pool.entries[proc_idx].actions, pending);
        if sig == 0 {
            let sh = knix_linux_signal::pending(target, 1, pending);
            if sh < 0 { return sh; }
            sig = knix_execution::interrupting_signal(pool.entries[proc_idx].actions, pending);
        }
        if sig != 0 {
            let op = wait.syscall_op;
            pool.entries[proc_idx].lock_wait[tslot] = knix_file_locks::LockWait {};
            if (pool.entries[proc_idx].actions.flags[sig] & knix_execution::RESTART) != 0 {
                pool.entries[proc_idx].threads.entries[tslot].reply = knix_abi::RESTART_SYSCALL;
                pool.entries[proc_idx].reply_restart[tslot] = op;
            } else {
                pool.entries[proc_idx].threads.entries[tslot].reply = knix_abi::ERR_INTR;
                pool.entries[proc_idx].reply_restart[tslot] = 0;
            }
            pool.entries[proc_idx].threads.entries[tslot].reply_pending = true;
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
                p.threads.entries[tslot].reply = reply_pid;
                p.threads.entries[tslot].reply_pending = true;
                p.reply_restart[tslot] = 0;
            }
        }
    }
}

fn find_thread_owner(pool: const ProcessPool&, tid: i32) -> i64, i64 {
    if tid <= 0 { return -1, -1; }
    for p_idx in pool.entries.len {
        if !pool.entries[p_idx].alive { continue; }
        let tslot = knix_execution::thread_slot(pool.entries[p_idx].threads, tid as u64);
        if tslot >= 0 { return p_idx, tslot; }
    }
    return -1, -1;
}

fn signal_blocked_for(p: const LinuxProcess&, target_tslot: i64, number: i32) -> bool {
    let bit = knix_execution::signal_bit(number);
    if target_tslot >= 0 {
        let ktid = p.threads.entries[target_tslot].kernel_id;
        var mask: u64 = 0;
        return ktid > 0 && knix_ptrace::get_mask(ktid, mask) == 0 && (mask & bit) != 0;
    }
    var all_blocked = true;
    var any_thread = false;
    for t in p.threads.entries {
        if t.id == 0 || t.kernel_id <= 0 { continue; }
        any_thread = true;
        var mask: u64 = 0;
        if knix_ptrace::get_mask(t.kernel_id, mask) < 0 || (mask & bit) == 0 {
            all_blocked = false;
            break;
        }
    }
    return any_thread && all_blocked;
}

fn deliver_ordinary(pool: const ProcessPool&, table: const knix_resources::DescriptorTable&,
                    pipe_rt: knix_linux_pipes::PipeRuntime&, timer_rt: knix_linux_timers::TimerSignalRuntime&,
                    target_idx: i64, target_tslot: i64, use_live_table: bool,
                    item: knix_execution::PendingSignal) -> bool {
    let p: const LinuxProcess& = pool.entries[target_idx];
    let blocked = signal_blocked_for(p, target_tslot, item.number);
    if blocked && pipe_rt.sigfds[target_idx].has_fd &&
       knix_linux_pipes::sigfd_watches(table, p.bindings, use_live_table, item.number) {
        return knix_linux_pipes::enqueue_sigfd(pipe_rt, target_idx, item);
    }
    knix_linux_timers::ensure(timer_rt, target_idx);
    if target_tslot >= 0 {
        let tid = p.threads.entries[target_tslot].id;
        return knix_linux_timers::enqueue_thread(timer_rt, target_idx, tid, p.actions, item, blocked);
    }
    return knix_linux_timers::enqueue_proc(timer_rt, target_idx, p.actions, item, blocked);
}

fn notify_parent_sigchld(registry: const knix_execution::ProcessRegistry&, pool: const ProcessPool&,
                         table: const knix_resources::DescriptorTable&, pipe_rt: knix_linux_pipes::PipeRuntime&,
                         timer_rt: knix_linux_timers::TimerSignalRuntime&,
                         child_idx: i64, cld_code: u32, status_val: u32, child_uid: u32, active_idx: i64) {
    let parent_idx = knix_execution::process_slot(registry, registry.entries[child_idx].parent);
    if parent_idx < 0 || parent_idx >= pool.entries.len || !pool.entries[parent_idx].alive { return; }
    let p_act = pool.entries[parent_idx].actions;
    if p_act.handlers[17] == 1 { return; }
    if (cld_code == CLD_STOPPED || cld_code == CLD_CONTINUED) &&
       (p_act.flags[17] & knix_execution::NO_CHILD_STOP) != 0 { return; }
    let item = knix_execution::PendingSignal {
        number: knix_execution::SIG_CHILD as i32,
        code: cld_code,
        sender: registry.entries[child_idx].pid,
        value: status_val,
        uid: child_uid,
        process_directed: true,
    };
    deliver_ordinary(pool, table, pipe_rt, timer_rt, parent_idx, -1, parent_idx == active_idx, item);
}

fn deliver_signal_to_proc(registry: knix_execution::ProcessRegistry&, pool: const ProcessPool&,
                          table: const knix_resources::DescriptorTable&, pipe_rt: knix_linux_pipes::PipeRuntime&,
                          timer_rt: knix_linux_timers::TimerSignalRuntime&,
                          target_idx: i64, target_tslot: i64, active_idx: i64,
                          item: knix_execution::PendingSignal) -> bool {
    let sig = item.number as u64;
    if sig == 0 { return true; }
    if sig == knix_execution::SIG_KILL {
        registry.entries[target_idx].stopped = false;
        registry.entries[target_idx].kill_pending = true;
        return true;
    }
    if sig == knix_execution::SIG_STOP ||
       (knix_execution::terminal_stop(sig) && pool.entries[target_idx].actions.handlers[sig as i64] == 0) {
        if knix_execution::stop_process(registry.entries[target_idx], sig as u32) {
            notify_parent_sigchld(registry, pool, table, pipe_rt, timer_rt, target_idx, CLD_STOPPED, sig as u32,
                                  pool.entries[target_idx].identities[0].user.real, active_idx);
        }
        return true;
    }
    if sig == knix_execution::SIG_CONT {
        if knix_execution::continue_process(registry.entries[target_idx]) {
            notify_parent_sigchld(registry, pool, table, pipe_rt, timer_rt, target_idx, CLD_CONTINUED,
                                  knix_execution::SIG_CONT as u32,
                                  pool.entries[target_idx].identities[0].user.real, active_idx);
        }
        return deliver_ordinary(pool, table, pipe_rt, timer_rt, target_idx, target_tslot, target_idx == active_idx, item);
    }
    return deliver_ordinary(pool, table, pipe_rt, timer_rt, target_idx, target_tslot, target_idx == active_idx, item);
}

fn finish_child_process(registry: knix_execution::ProcessRegistry&, pool: ProcessPool&,
                        child_idx: i64, status: knix_execution::ProcessExit,
                        table: knix_resources::DescriptorTable&, ro_mounts: knix_ro_mount_io::HostMounts&,
                        sockets: knix_unix_sockets::UnixSockets&, pipe_rt: knix_linux_pipes::PipeRuntime&,
                        timer_rt: knix_linux_timers::TimerSignalRuntime&) {
    let child: LinuxProcess& = pool.entries[child_idx];
    let child_vpid = registry.entries[child_idx].pid;
    let child_uid = child.identities[0].user.real;
    child.final_cpu = knix_execution::sum_cpu(sample_process_cpu(child), child.children_cpu);
    knix_file_locks::release_posix_process(ro_mounts.locks, child_vpid);
    close_all_fds(child, table, ro_mounts, sockets);
    stop_workers(child);
    child.alive = false;
    pipe_rt.sigfds[child_idx].pending.clear();
    pipe_rt.sigfds[child_idx].has_fd = false;
    knix_linux_timers::reset_process(timer_rt, child_idx);
    let parent_vpid = registry.entries[child_idx].parent;
    var pdeath_targets: i64[..knix_execution::PROCESS_LIMIT] = [];
    for i in pool.entries.len {
        if i != child_idx && pool.entries[i].alive &&
           registry.entries[i].pdeathsig > 0 && registry.entries[i].parent == child_vpid {
            pdeath_targets.push(i);
        }
    }
    knix_execution::exit_child(registry, child_idx, status);
    wake_vfork_parent(pool, child_idx);
    let parent_idx = knix_execution::process_slot(registry, parent_vpid);
    var auto_reap = false;
    if parent_idx >= 0 && parent_idx < pool.entries.len && pool.entries[parent_idx].alive {
        let p_act = pool.entries[parent_idx].actions;
        auto_reap = p_act.handlers[17] == 1 || (p_act.flags[17] & knix_execution::NO_CHILD_WAIT) != 0;
    }
    knix_resources::set_pidfd_state(table, child_vpid, if auto_reap { knix_resources::PidFdState.Reaped } else { knix_resources::PidFdState.Exited });
    for idx in pdeath_targets {
        let sig = registry.entries[idx].pdeathsig;
        deliver_signal_to_proc(registry, pool, table, pipe_rt, timer_rt, idx, -1, child_idx,
                               knix_execution::PendingSignal { number: sig, code: 0, sender: child_vpid, uid: child_uid, process_directed: true });
    }
    if auto_reap {
        registry.entries[child_idx] = knix_execution::ProcessEntry {};
    } else if parent_idx >= 0 && parent_idx < pool.entries.len && pool.entries[parent_idx].alive {
        let cld_code = if status.signaled { CLD_KILLED } else { CLD_EXITED };
        notify_parent_sigchld(registry, pool, table, pipe_rt, timer_rt, child_idx, cld_code, status.value, child_uid, -1);
    }
}

fn handle_kill(registry: knix_execution::ProcessRegistry&, pool: const ProcessPool&,
               table: const knix_resources::DescriptorTable&, pipe_rt: knix_linux_pipes::PipeRuntime&,
               timer_rt: knix_linux_timers::TimerSignalRuntime&,
               sender_idx: i64, caller_uid: u32, target_raw: u64, sig_raw: u64) -> i64 {
    let target = (target_raw & 0xffffffff) as! i32;
    let sig = sig_raw & 0xffffffff;
    if sig > knix_execution::SIGNAL_COUNT { return knix_abi::ERR_INVAL; }
    let caller = registry.entries[sender_idx];
    let item = knix_execution::PendingSignal { number: sig as i32, code: 0, sender: caller.pid, uid: caller_uid, process_directed: true };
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
            deliver_signal_to_proc(registry, pool, table, pipe_rt, timer_rt, i, -1, sender_idx, item);
        }
    }
    return if matched { 0 } else { knix_abi::ERR_SRCH };
}

fn handle_tkill(registry: knix_execution::ProcessRegistry&, pool: const ProcessPool&,
                table: const knix_resources::DescriptorTable&, pipe_rt: knix_linux_pipes::PipeRuntime&,
                timer_rt: knix_linux_timers::TimerSignalRuntime&,
                sender_idx: i64, caller_uid: u32, call: u64, frame: const u64[:]) -> i64 {
    var sig: u64 = 0;
    var t_idx: i64 = -1;
    var t_slot: i64 = -1;
    if call == knix_abi::SYS_TGKILL {
        let tgid = (frame[1] & 0xffffffff) as! i32;
        let tid = (frame[2] & 0xffffffff) as! i32;
        sig = frame[3] & 0xffffffff;
        if tgid <= 0 || tid <= 0 { return knix_abi::ERR_INVAL; }
        if sig > knix_execution::SIGNAL_COUNT { return knix_abi::ERR_INVAL; }
        t_idx = knix_execution::process_slot(registry, tgid);
        if t_idx < 0 || !pool.entries[t_idx].alive { return knix_abi::ERR_SRCH; }
        t_slot = knix_execution::thread_slot(pool.entries[t_idx].threads, tid as u64);
        if t_slot < 0 { return knix_abi::ERR_SRCH; }
    } else {
        let tid = (frame[1] & 0xffffffff) as! i32;
        sig = frame[2] & 0xffffffff;
        if tid <= 0 { return knix_abi::ERR_INVAL; }
        if sig > knix_execution::SIGNAL_COUNT { return knix_abi::ERR_INVAL; }
        let owner, tslot = find_thread_owner(pool, tid);
        if owner < 0 { return knix_abi::ERR_SRCH; }
        t_idx = owner;
        t_slot = tslot;
    }
    if sig != 0 {
        let item = knix_execution::PendingSignal {
            number: sig as i32,
            code: knix_execution::SI_TKILL,
            sender: registry.entries[sender_idx].pid,
            uid: caller_uid,
        };
        deliver_signal_to_proc(registry, pool, table, pipe_rt, timer_rt, t_idx, t_slot, sender_idx, item);
    }
    return 0;
}

fn handle_sigqueueinfo(pid: i32, memory: const knix_execution::GuestMemory&,
                       registry: knix_execution::ProcessRegistry&, pool: const ProcessPool&,
                       table: const knix_resources::DescriptorTable&, pipe_rt: knix_linux_pipes::PipeRuntime&,
                       timer_rt: knix_linux_timers::TimerSignalRuntime&,
                       sender_idx: i64, directed: bool, frame: const u64[:]) -> i64 {
    let tgid = (frame[1] & 0xffffffff) as! i32;
    let tid = if directed { (frame[2] & 0xffffffff) as! i32 } else { 0 };
    let sig = (if directed { frame[3] } else { frame[2] }) & 0xffffffff;
    let info_addr = if directed { frame[4] } else { frame[3] };
    var item, rc = knix_linux_timers::read_queued_info(pid, memory, info_addr, sig, false);
    if rc < 0 { return rc; }
    if sig > knix_execution::SIGNAL_COUNT { return knix_abi::ERR_INVAL; }
    if directed && (tgid <= 0 || tid <= 0) { return knix_abi::ERR_INVAL; }
    let t_idx = knix_execution::process_slot(registry, tgid);
    if t_idx < 0 || !pool.entries[t_idx].alive { return knix_abi::ERR_SRCH; }
    var t_slot: i64 = -1;
    if directed {
        t_slot = knix_execution::thread_slot(pool.entries[t_idx].threads, tid as u64);
        if t_slot < 0 { return knix_abi::ERR_SRCH; }
    }
    if t_idx != sender_idx && ((item.code as! i32) >= 0 || item.code == knix_execution::SI_TKILL) {
        return knix_abi::ERR_PERM;
    }
    if sig == 0 { return 0; }
    item.process_directed = !directed;
    let ok = deliver_signal_to_proc(registry, pool, table, pipe_rt, timer_rt, t_idx, t_slot, sender_idx, item);
    return if ok { 0 } else { knix_abi::ERR_AGAIN };
}

fn open_pidfd(table: knix_resources::DescriptorTable&, pid: i32, flags: u64,
              state: knix_resources::PidFdState = .Running) -> i64 {
    let fd = knix_resources::open_resource(table, .PidFd, pid, true, 2 | flags);
    if fd < 0 { return knix_io::fd_result(fd); }
    let desc = knix_resources::slot(table, knix_resources::GuestFd { fd });
    table.descriptions[desc].pid_state = state;
    return fd;
}

fn pidfd_open(registry: const knix_execution::ProcessRegistry&, pool: const ProcessPool&,
              table: knix_resources::DescriptorTable&, pid_raw: u64, flags_raw: u64) -> i64 {
    let pid = (pid_raw & 0xffffffff) as! i32;
    let flags = flags_raw & 0xffffffff;
    if pid <= 0 || (flags & ~(knix_process_abi::PIDFD_THREAD | knix_io::O_NONBLOCK)) != 0 {
        return knix_abi::ERR_INVAL;
    }
    let leader = knix_execution::process_slot(registry, pid);
    var state = knix_resources::PidFdState.Running;
    if leader >= 0 {
        if registry.entries[leader].exited { state = .Exited; }
    } else {
        let owner, _ = find_thread_owner(pool, pid);
        if owner < 0 { return knix_abi::ERR_SRCH; }
        if (flags & knix_process_abi::PIDFD_THREAD) == 0 { return knix_abi::ERR_NOENT; }
    }
    return open_pidfd(table, pid, flags, state);
}

fn pidfd_getfd(registry: const knix_execution::ProcessRegistry&, pool: const ProcessPool&,
               table: knix_resources::DescriptorTable&, proc_idx: i64,
               pidfd_raw: u64, target_fd_raw: u64, flags_raw: u64) -> i64 {
    if (flags_raw & 0xffffffff) != 0 { return knix_abi::ERR_INVAL; }
    let pidfd = (pidfd_raw & 0xffffffff) as! i32;
    let target_fd = (target_fd_raw & 0xffffffff) as! i32;
    let file, found = knix_resources::describe(table, knix_resources::GuestFd { pidfd });
    if !found || file.kind != .PidFd { return knix_abi::ERR_BADF; }
    let task = file.resource as i32;
    let live_owner, _ = find_thread_owner(pool, task);
    let owner = if live_owner >= 0 { live_owner } else { knix_execution::process_slot(registry, task) };
    if owner < 0 { return knix_abi::ERR_SRCH; }
    if owner != proc_idx && !registry.entries[owner].dumpable { return knix_abi::ERR_PERM; }
    if live_owner < 0 || !pool.entries[owner].alive { return knix_abi::ERR_SRCH; }
    let source = knix_resources::GuestFd { target_fd };
    let index = if owner == proc_idx { knix_resources::slot(table, source) }
                else { knix_resources::slot(pool.entries[owner].bindings, source) };
    return knix_io::fd_result(knix_resources::duplicate_description(table, index, 0, true));
}

fn pidfd_send_signal(pid: i32, memory: const knix_execution::GuestMemory&,
                     registry: knix_execution::ProcessRegistry&, pool: const ProcessPool&,
                     table: const knix_resources::DescriptorTable&, pipe_rt: knix_linux_pipes::PipeRuntime&,
                     timer_rt: knix_linux_timers::TimerSignalRuntime&,
                     proc_idx: i64, tslot: i64, pidfd_raw: u64, sig_raw: u64, info_addr: u64, flags_raw: u64) -> i64 {
    let fd = (pidfd_raw & 0xffffffff) as! i32;
    let sig = sig_raw & 0xffffffff;
    let flags = flags_raw & 0xffffffff;
    if flags != 0 && flags != knix_process_abi::PIDFD_SIGNAL_THREAD &&
       flags != knix_process_abi::PIDFD_SIGNAL_THREAD_GROUP &&
       flags != knix_process_abi::PIDFD_SIGNAL_PROCESS_GROUP { return knix_abi::ERR_INVAL; }
    let caller = registry.entries[proc_idx].pid;
    let caller_tid = pool.entries[proc_idx].threads.entries[tslot].id;
    let caller_uid = pool.entries[proc_idx].identities[tslot].user.real;
    var target = caller;
    var thread_directed = false;
    if fd == knix_process_abi::PIDFD_SELF_THREAD {
        target = caller_tid;
        thread_directed = true;
    } else if fd != knix_process_abi::PIDFD_SELF_THREAD_GROUP {
        let file, found = knix_resources::describe(table, knix_resources::GuestFd { fd });
        if !found || file.kind != .PidFd { return knix_abi::ERR_BADF; }
        target = file.resource as i32;
        thread_directed = (file.status_flags & knix_process_abi::PIDFD_THREAD) != 0;
    }
    if flags != 0 { thread_directed = flags == knix_process_abi::PIDFD_SIGNAL_THREAD; }
    var item = knix_execution::PendingSignal {
        number: sig as i32,
        code: if thread_directed { knix_execution::SI_TKILL } else { 0 },
        sender: caller,
        uid: caller_uid,
    };
    if info_addr != 0 {
        if knix_execution::accessible(memory, knix_execution::GuestAddress { info_addr }, knix_execution::CAN_READ) < 128 {
            return knix_abi::ERR_FAULT;
        }
        var raw: u8[48] = [0; 48];
        if knix_memory::read(pid, info_addr, raw[..]) != 48 { return knix_abi::ERR_FAULT; }
        let queued = knix_x64_signal_frame::read_info(raw[..], sig);
        let si_signo = knix_elf::le32(raw[..], 0) as u64;
        if si_signo != sig { return knix_abi::ERR_INVAL; }
        if (target != caller_tid || flags == knix_process_abi::PIDFD_SIGNAL_PROCESS_GROUP) &&
           ((queued.code as! i32) >= 0 || queued.code == knix_execution::SI_TKILL) {
            return knix_abi::ERR_PERM;
        }
        item = queued;
    }
    if sig > knix_execution::SIGNAL_COUNT { return knix_abi::ERR_INVAL; }
    if flags == knix_process_abi::PIDFD_SIGNAL_PROCESS_GROUP {
        var matched = false;
        for i in pool.entries.len {
            let entry = registry.entries[i];
            if entry.pid == 0 || entry.exited || !pool.entries[i].alive || entry.pgid != target { continue; }
            matched = true;
            if sig != 0 { deliver_signal_to_proc(registry, pool, table, pipe_rt, timer_rt, i, -1, proc_idx, item); }
        }
        return if matched { 0 } else { knix_abi::ERR_SRCH };
    }
    let leader = knix_execution::process_slot(registry, target);
    let live_owner, live_tslot = find_thread_owner(pool, target);
    let owner = if leader >= 0 { leader } else { live_owner };
    if owner < 0 { return knix_abi::ERR_SRCH; }
    if registry.entries[owner].exited { return 0; }
    if thread_directed && live_tslot < 0 { return 0; }
    if sig != 0 {
        deliver_signal_to_proc(registry, pool, table, pipe_rt, timer_rt, owner, if thread_directed { live_tslot } else { -1 }, proc_idx, item);
    }
    return 0;
}

fn process_error_code(err: knix_execution::ProcessError) -> i64 {
    if err == .None { return 0; }
    if err == .Invalid { return knix_abi::ERR_INVAL; }
    if err == .Missing { return knix_abi::ERR_SRCH; }
    if err == .ChildExecuted { return knix_abi::ERR_ACCES; }
    return knix_abi::ERR_PERM;
}
