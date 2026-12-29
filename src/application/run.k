import std;
import os;
import slice_pool;
import application.futex;
import application.credential_store;
import application.guest_io;
import application.guest_memory;
import application.identity_calls;
import application.linux_calls;
import application.linux_net;
import application.linux_pipes;
import application.linux_processes;
import application.linux_shared_maps;
import application.linux_sockets;
import application.linux_terminals;
import application.linux_timers;
import application.linux_xattrs;
import application.net_config;
import application.file_calls;
import application.page_calls;
import application.page_requests;
import application.program_image;
import application.random_calls;
import application.resource_limit_calls;
import application.ro_mount_io;
import application.robust_futex;
import application.scheduling_calls;
import application.signal_calls;
import application.snapshot;
import application.thread_calls;
import application.worker_proto;
import domain.execution.address_space;
import domain.execution.cpu_time;
import domain.execution.deadline_scheduling;
import domain.execution.fair_scheduling;
import domain.execution.guest_process;
import domain.execution.page_arena;
import domain.execution.process_group;
import domain.execution.resource_limits;
import domain.execution.scheduling;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import domain.execution.futex_priority;
import domain.policy.grants;
import domain.policy.credentials;
import domain.resources.descriptor_table;
import domain.resources.file_locks;
import domain.resources.pipes;
import domain.resources.ro_mounts;
import domain.resources.terminals;
import domain.resources.unix_sockets;
import domain.resources.virtual_files;
import domain.snapshot.image;
import platform.linux_fast;
import platform.linux_file;
import platform.linux_kernel;
import platform.linux_ptrace;
import platform.linux_ro_mounts;
import platform.linux_startup;
import platform.linux_signal;
import platform.linux_syscall;
import platform.linux_trace;
import platform.linux_tty;
import platform.native;
import shim.elf64;
import shim.initial_stack;
import shim.linux_aarch64.syscall;
import shim.linux_clock;
import shim.linux_cpu_time;
import shim.linux_stat;
import shim.linux_x86_64.syscall;

namespace knix_run;

fn report(message: const u8[:]) {
    write_stderr("knix: ");
    write_stderr(message);
    write_stderr("\n");
}

fn report_backend(message: const u8[:], result: i64) {
    write_stderr(str("knix: ", message, " (errno ", -result, ")\n"));
}

fn unavailable() -> i64 {
    report("no supported guest execution backend is available");
    return 125;
}

fn validate_initial_cwd(files: const knix_resources::VirtualFiles&, ro_mounts: const knix_ro_mount_io::HostMounts&,
                        path: const u8[:], normalized: u8[>..]&) -> bool {
    if path.len == 0 { normalized.clear(); normalized.push(47); return true; }
    if path[0] != 47 || !knix_ro_mount_io::join_and_normalize("/", path, normalized) { return false; }
    let norm = normalized[..];
    if norm == "/" || norm == "/dev" || norm == "/dev/pts" || norm == "/proc" || norm == "/proc/self" || norm == "/proc/self/fd" {
        return true;
    }
    if knix_ro_mount_io::has_mounts(ro_mounts) {
        var m_idx: i64 = -1;
        var st = knix_linux_ro_mounts::HostStat {};
        var resolved: u8[>..] = [];
        let rc = knix_ro_mount_io::stat_path(ro_mounts, "/", norm, true, m_idx, st, resolved);
        if rc == 0 { return (st.mode & 0xf000) == 0x4000; }
        if rc == knix_ro_mount_io::VIRTUAL_ANCESTOR { return true; }
    }
    let entry, status = knix_resources::resolve_path(files, knix_resources::DirectoryId {}, norm);
    return status == .Found && entry.kind == .Directory;
}

fn run_with_standard_streams<Read, Fork>(argv: u8[:][:], inputs: u8[:][:], ro_dirs: u8[:][:], rw_dir: const u8[:],
                                         stdin_file: const u8[:], machine: i32,
                                         scheduling: knix_limit_calls::SchedulingGrant, identity: knix_identity_calls::IdentityGrant,
                                         read: Read, fork: Fork, use_tty: bool = false,
                                         env_vars: u8[:][:] = [], initial_cwd: const u8[:] = "",
                                         exclusive_workspace: bool = false,
                                         rw_dirs: u8[:][:] = [],
                                         net_cfg: knix_net_config::NetConfig = knix_net_config::NetConfig {}, elf_path: const u8[:] = "",
                                         has_inline_stdin: bool = false, inline_stdin: const u8[:] = "",
                                         preloaded_image: const u8[:] = "",
                                         checkpoint_out: const u8[:] = "") -> i64 {
    if machine == 0 { return unavailable(); }
    var files = knix_resources::VirtualFiles {};
    var contents: u8[>..] = [];
    for i in inputs.len / 2 {
        let guest = inputs[i * 2];
        let host = inputs[i * 2 + 1];
        if guest.len == 0 || guest[0] != 47 ||
           !read(host, knix_resources::remaining_bytes(files), contents) ||
           !knix_resources::add_file(files, guest, contents) {
            report("invalid read-only file grant");
            return 126;
        }
    }
    var ro_mounts = knix_ro_mount_io::HostMounts {
        owner_uid: identity.identity.uid,
        owner_gid: identity.identity.gid,
    };
    defer knix_ro_mount_io::close_all(ro_mounts);
    for i in ro_dirs.len / 2 {
        let guest_dir = ro_dirs[i * 2];
        let host_dir = ro_dirs[i * 2 + 1];
        if !knix_ro_mount_io::add(ro_mounts, files, guest_dir, host_dir, true) {
            report("invalid read-only directory mount");
            return 126;
        }
    }
    if rw_dir.len != 0 && !knix_ro_mount_io::add(ro_mounts, files, "/work", rw_dir, false) {
        report("invalid writable workspace mount");
        return 126;
    }
    for i in rw_dirs.len / 2 {
        if !knix_ro_mount_io::add(ro_mounts, files, rw_dirs[i * 2], rw_dirs[i * 2 + 1], false) {
            report("invalid writable directory mount");
            return 126;
        }
    }
    if (rw_dir.len != 0 || rw_dirs.len != 0) && !knix_ro_mount_io::lock_workspace(ro_mounts, exclusive_workspace) {
        report("workspace busy or locking unavailable");
        return 126;
    }
    var rof_env: u8[>..] = [];
    if env("KRUN_RO_FILES", rof_env) && rof_env.len > 0 {
        ro_mounts.ro_files.append(rof_env[..]);
    }
    install_proc_mounts(files, ro_mounts);
    var norm_cwd: u8[>..] = [];
    if !validate_initial_cwd(files, ro_mounts, initial_cwd, norm_cwd) {
        report("invalid initial working directory");
        return 126;
    }
    var stdin_bytes: u8[>..] = [];
    var has_stdin = false;
    var live_stdin = false;
    if has_inline_stdin {
        stdin_bytes.append(inline_stdin);
        has_stdin = true;
    } else if !use_tty && stdin_file == "-" {
        live_stdin = true;
    } else if stdin_file.len != 0 {
        if !read(stdin_file, knix_resources::MAX_FILE_BYTES, stdin_bytes) {
            report("invalid stdin file grant");
            return 126;
        }
        has_stdin = true;
    }
    let grants = knix_policy::GrantSet {
        stdout: true,
        stderr: true,
        output_limit: knix_limit_calls::output_bytes(scheduling),
        timeout_ms: knix_limit_calls::timeout_ms(scheduling, 5000),
    };
    return launch(argv, grants, files, ro_mounts, has_stdin, stdin_bytes[..], use_tty, machine as u16, scheduling, identity,
                  read, fork, env_vars, norm_cwd[..], net_cfg, elf_path, preloaded_image, live_stdin, checkpoint_out);
}

fn restore_with_standard_streams<Read, Fork>(snapshot_path: const u8[:], inputs: u8[:][:], ro_dirs: u8[:][:], rw_dir: const u8[:],
                                             machine: i32,
                                             scheduling: knix_limit_calls::SchedulingGrant, identity: knix_identity_calls::IdentityGrant,
                                             read: Read, fork: Fork, use_tty: bool = false,
                                             exclusive_workspace: bool = false,
                                             rw_dirs: u8[:][:] = [],
                                             net_cfg: knix_net_config::NetConfig = knix_net_config::NetConfig {},
                                             checkpoint_out: const u8[:] = "") -> i64 {
    if machine == 0 { return unavailable(); }
    var rst = knix_snapshot::RestoredState {};
    defer knix_snapshot::unmap_state(rst);
    let verr = knix_snapshot::load_and_verify(snapshot_path, machine as u16, rst);
    if verr != .Ok {
        if verr == .ArchMismatch { report("snapshot restore rejected: architecture mismatch"); }
        else if verr == .FeatureMismatch { report("snapshot restore rejected: CPU feature mismatch"); }
        else if verr == .DigestMismatch { report("snapshot restore rejected: SHA-256 integrity mismatch"); }
        else if verr == .ActiveExternalSocket { report("snapshot restore rejected: active external socket"); }
        else if verr == .UnsafeMountPath { report("snapshot restore rejected: unsafe mount path"); }
        else { report("snapshot restore rejected: invalid or corrupted snapshot"); }
        return 126;
    }

    // Apply full sandbox, mount, and network policy BEFORE creating or resuming any guest process.
    var files = knix_resources::VirtualFiles {};
    var contents: u8[>..] = [];
    for i in inputs.len / 2 {
        let guest = inputs[i * 2];
        let host = inputs[i * 2 + 1];
        if guest.len == 0 || guest[0] != 47 ||
           !read(host, knix_resources::remaining_bytes(files), contents) ||
           !knix_resources::add_file(files, guest, contents) {
            report("invalid read-only file grant");
            return 126;
        }
    }
    var ro_mounts = knix_ro_mount_io::HostMounts {
        owner_uid: rst.uid,
        owner_gid: rst.gid,
    };
    defer knix_ro_mount_io::close_all(ro_mounts);
    for i in ro_dirs.len / 2 {
        if !knix_ro_mount_io::add(ro_mounts, files, ro_dirs[i * 2], ro_dirs[i * 2 + 1], true) {
            report("invalid read-only directory mount");
            return 126;
        }
    }
    if rw_dir.len != 0 && !knix_ro_mount_io::add(ro_mounts, files, "/work", rw_dir, false) {
        report("invalid writable workspace mount");
        return 126;
    }
    for i in rw_dirs.len / 2 {
        if !knix_ro_mount_io::add(ro_mounts, files, rw_dirs[i * 2], rw_dirs[i * 2 + 1], false) {
            report("invalid writable directory mount");
            return 126;
        }
    }
    if (rw_dir.len != 0 || rw_dirs.len != 0) && !knix_ro_mount_io::lock_workspace(ro_mounts, exclusive_workspace) {
        report("workspace busy or locking unavailable");
        return 126;
    }
    install_proc_mounts(files, ro_mounts);
    let grants = knix_policy::GrantSet {
        stdout: true,
        stderr: true,
        output_limit: knix_limit_calls::output_bytes(scheduling),
        timeout_ms: knix_limit_calls::timeout_ms(scheduling, 5000),
    };
    let started = knix_platform::knix_monotonic_ms();
    if started < 0 { return 125; }
    let deadline = if grants.timeout_ms > 0 { started + grants.timeout_ms } else { 0x7fffffffffffffff };
    let cpu_seconds = if grants.timeout_ms > 0 { ((grants.timeout_ms + 1999) / 1000) as u64 } else { 0xffffffff };

    // Stage LoadPlan segments with saved bytes & final W^X protections via knix-bootstrap before seccomp lock.
    var boot_prog = knix_program::ProgramImage {};
    boot_prog.transfer = rst.memory.image.entry;
    var boot_img: u8[>..] = [];
    if !knix_snapshot::build_boot_image(rst, boot_prog.plan, boot_img) {
        report("snapshot restore failed: LoadPlan exceeds boot image bounds");
        return 126;
    }
    var dummy_stk: u8[64] = [0; 64];
    var fast_base: u64 = 0;
    var fast_map: u64 = 0;
    let stack_size = knix_execution::STACK_TOP - rst.memory.stack_base;
    let arena_bytes = max(knix_limit_calls::arena_bytes(scheduling), rst.memory.arena_limit) & ~4095;
    let child = start_traced(boot_prog, boot_img[..], dummy_stk[..], knix_execution::STACK_TOP - 64,
                             files, arena_bytes, deadline, machine as u16, fast_base, fast_map, fork,
                             false, rst.memory.stack_base, stack_size, cpu_seconds);
    if child < 0 {
        report_backend("cannot spawn restore guest worker", child);
        return 125;
    }
    let pid = child as i32;
    let herr = knix_snapshot::hydrate_guest_worker(pid, machine as u16, deadline, rst, true, true);
    knix_memory::release_pages(boot_img[..]);
    boot_img.clear();
    knix_snapshot::unmap_state(rst);
    knix_memory::release_pages(rst.raw_file[..]);
    rst.raw_file.clear();
    if herr != .Ok {
        knix_linux_trace::stop_task(pid);
        report("snapshot restore failed during guest hydration");
        return 126;
    }
    var cred_id = identity.identity;
    cred_id.uid = rst.uid;
    cred_id.gid = rst.gid;
    let credentials = knix_policy::launch_credentials(cred_id);
    let child_signals = knix_linux_trace::begin_child_notifications(deadline);
    defer knix_linux_trace::end_child_notifications(child_signals);
    let cwd_view: const u8[:] = if rst.cwd.len > 0 { rst.cwd[..] } else { "/" };
    let exe_view: const u8[:] = if rst.exe.len > 0 { rst.exe[..] } else { "/bin/restored" };
    return execute(pid, deadline, rst.memory.image, grants, files, ro_mounts, false, "", use_tty, exe_view,
                   machine as u16, scheduling, credentials, child_signals, fast_base, fast_map, fork,
                   cwd_view, net_cfg, false, checkpoint_out, true, rst);
}

fn launch<Read, Fork>(argv: u8[:][:], grants: knix_policy::GrantSet, files: knix_resources::VirtualFiles&,
                      ro_mounts: knix_ro_mount_io::HostMounts&, has_stdin: bool, stdin_bytes: const u8[:], use_tty: bool, machine: u16,
                      scheduling: knix_limit_calls::SchedulingGrant,
                      identity: knix_identity_calls::IdentityGrant, read: Read, fork: Fork,
                      env_vars: u8[:][:] = [], initial_cwd: const u8[:] = "/",
                      net_cfg: knix_net_config::NetConfig = knix_net_config::NetConfig {}, elf_path: const u8[:] = "",
                      preloaded_image: const u8[:] = "", live_stdin: bool = false,
                      checkpoint_out: const u8[:] = "") -> i64 {
    var image: u8[>..] = [];
    if preloaded_image.len > 0 {
        image.append(preloaded_image);
    } else if !read(if elf_path.len > 0 { elf_path } else { argv[0] }, knix_execution::MAX_IMAGE_BYTES, image) {
        report("cannot read ELF image");
        return 126;
    }
    var program = knix_program::ProgramImage {};
    let read_interp = fn[ro_mounts: const knix_ro_mount_io::HostMounts&](path: const u8[:], out: u8[>..]&) -> bool {
        if path.len == 0 {
            knix_memory::release_pages(out[..]);
            out.clear();
            return true;
        }
        return knix_ro_mount_io::read_whole_file(ro_mounts, path, knix_execution::MAX_IMAGE_BYTES as i64, out);
    };
    let problem = knix_program::prepare_program_with(image, files, machine, program, read_interp);
    if problem.len != 0 {
        report(problem);
        return 126;
    }
    attach_clock(image, machine, program.plan);
    let plan = program.plan;
    var stack: u8[>..] = [];
    var entropy: u8[16] = [0; 16];
    if !random_bytes(entropy[..]) {
        report("cannot obtain guest startup entropy");
        return 125;
    }
    let credentials = knix_policy::launch_credentials(identity.identity);
    var env_views: const u8[:][>..] = [];
    for item in env_vars { env_views.push(item); }
    // A second glibc arena can reserve 64 MiB, the full default guest
    // arena. Keep an explicit image or workload preference authoritative.
    if net_cfg.pod.id.len > 0 && !knix_limit_calls::has_env_key(env_views[..], "MALLOC_ARENA_MAX=") {
        env_views.push("MALLOC_ARENA_MAX=1");
    }
    if use_tty && !knix_limit_calls::has_env_key(env_views[..], "TERM=") {
        env_views.push("TERM=xterm-256color");
    }
    if net_cfg.ssh_agent_enabled && net_cfg.mode == .Online && !knix_limit_calls::has_env_key(env_views[..], "SSH_AUTH_SOCK=") {
        env_views.push("SSH_AUTH_SOCK=/run/krun-agent/ssh-agent.sock");
    }
    var arg_views: const u8[:][>..] = [];
    for item in argv { arg_views.push(item); }
    let stack_pointer = if env_views.len == 0 {
        knix_stack::build_stack(argv, plan, entropy[..], stack, credentials)
    } else {
        knix_stack::build_stack_env(arg_views[..], env_views[..], "", plan, entropy[..], stack, credentials)
    };
    if stack_pointer == 0 {
        report("guest arguments exceed the initial stack limit");
        return 126;
    }

    let started = knix_platform::knix_monotonic_ms();
    if started < 0 {
        report_backend("cannot read monotonic clock", started);
        return 125;
    }
    let deadline = if grants.timeout_ms > 0 { started + grants.timeout_ms } else { 0x7fffffffffffffff };
    let cpu_seconds = if grants.timeout_ms > 0 { ((grants.timeout_ms + 1999) / 1000) as u64 } else { 0xffffffff };
    var fast_base: u64 = 0;
    var fast_map: u64 = 0;
    // Older x86-64 loaders reserve multi-MiB alignment gaps for shared
    // libraries. Preserve any explicit memory limit and the static default.
    var effective = scheduling;
    if machine == knix_elf::X86_64 && plan.interpreter_base != 0 &&
       net_cfg.pod.id.len > 0 && scheduling.mem_limit_mb == 0 {
        effective.mem_limit_mb = 128;
    }
    let child_signals = knix_linux_trace::begin_child_notifications(deadline);
    defer knix_linux_trace::end_child_notifications(child_signals);
    let child = start_traced(program, image, stack, stack_pointer, files, knix_limit_calls::arena_bytes(effective),
                             deadline, machine, fast_base, fast_map, fork, true,
                             knix_execution::STACK_BASE, knix_execution::STACK_SIZE, cpu_seconds);
    if child < 0 {
        report_backend("cannot prepare guest process", child);
        return 125;
    }
    knix_memory::release_pages(image[..]);
    image.clear();
    knix_memory::release_pages(stack[..]);
    stack.clear();
    let pid = child as i32;
    var empty_rst = knix_snapshot::RestoredState {};
    return execute(pid, deadline, plan, grants, files, ro_mounts, has_stdin, stdin_bytes, use_tty, argv[0], machine, effective, credentials,
                   child_signals, fast_base, fast_map, fork, initial_cwd, net_cfg, live_stdin, checkpoint_out, false, empty_rst);
}

// glibc 2.19 falls back to a legacy fixed-address clock call without a
// vDSO. Provide only the versioned clock entry in a separate RX page.
// The existing mapping checks also cover guest collisions and byte limits.
fn attach_clock(image: u8[>..]&, machine: u16, plan: knix_execution::LoadPlan&) {
    if machine != knix_elf::X86_64 || plan.interpreter_base == 0 { return; }
    let clock = embed_file("../../build/clock.so");
    let page = knix_execution::PAGE_SIZE as i64;
    let start = (image.len + page - 1) / page * page;
    if clock.len < 64 || clock.len > page || start + clock.len > knix_execution::MAX_IMAGE_BYTES { return; }
    let base = knix_elf::INTERPRETER_BIAS - knix_execution::PAGE_SIZE;
    if !knix_execution::add_segment(plan, knix_execution::LoadSegment {
        address: knix_execution::GuestAddress { base },
        memory_size: knix_execution::PAGE_SIZE,
        file_offset: start as u64, file_size: clock.len as u64,
        permissions: knix_execution::CAN_READ | knix_execution::CAN_EXEC
    }) { return; }
    image.resize(start, 0);
    image.append(clock);
    plan.vdso_base = base;
}

fn start_traced<Fork>(program: const knix_program::ProgramImage&, image: const u8[:], stack: const u8[:],
                      stack_pointer: u64, files: const knix_resources::VirtualFiles&, arena_bytes: u64,
                      deadline: i64, machine: u16, fast_base: u64&, fast_map: u64&, fork: Fork,
                      allow_fast: bool = true, stack_base: u64 = knix_execution::STACK_BASE,
                      stack_size: u64 = knix_execution::STACK_SIZE, cpu_seconds: u64 = 0) -> i64 {
    let count = program.plan.segments.len;
    let file_count = knix_resources::snapshot_count(files);
    if count == 0 || count > knix_linux_startup::MAX_MAPPINGS || file_count > knix_linux_startup::MAX_BACKINGS {
        return knix_linux_trace::ERR_INVAL;
    }
    fast_base = 0;
    if allow_fast {
        var used: knix_linux_fast::Range[..(knix_linux_startup::MAX_MAPPINGS + 2)] = [];
        var exec_anchor: u64 = 0;
        for i in count {
            let seg = program.plan.segments[i];
            let pr = knix_execution::page_range(seg.address, seg.memory_size);
            used.push(knix_linux_fast::Range { pr.start, pr.limit });
            if (seg.permissions & knix_execution::CAN_EXEC) != 0 &&
               (exec_anchor == 0 || pr.limit < 0x10000000) {
                if pr.limit > exec_anchor { exec_anchor = pr.limit; }
            }
        }
        used.push(knix_linux_fast::Range { stack_base - knix_execution::PAGE_SIZE, knix_execution::STACK_TOP });
        used.push(knix_linux_fast::Range { knix_execution::ARENA_START, knix_execution::ARENA_END });
        fast_base = knix_linux_fast::choose_base(exec_anchor, knix_resources::snapshot_bytes(files).len as u64,
                                                 used[..], knix_execution::USER_END);
    }
    var request = knix_linux_startup::Startup {
        stack_base: stack_base,
        stack_size: stack_size,
        stack_pointer: stack_pointer,
        count: count as u64,
        file_count: file_count as u64,
        arena_size: arena_bytes,
        fast_base: fast_base,
        cpu_seconds: cpu_seconds,
    };
    for i in count {
        let segment = program.plan.segments[i];
        request.mappings[i] = knix_linux_startup::Mapping {
            address: segment.address.value,
            memory_size: segment.memory_size,
            file_offset: segment.file_offset,
            file_size: segment.file_size,
            flags: segment.permissions,
        };
    }
    for i in file_count {
        let id = knix_resources::FileId { i };
        request.files[i] = knix_linux_startup::Backing {
            offset: knix_resources::snapshot_offset(files, id) as u64,
            length: knix_resources::file_size(files, id) as u64,
        };
    }
    return knix_linux_startup::start(request, machine == knix_elf::AARCH64, program.transfer.value, image, stack,
                                     knix_resources::snapshot_bytes(files), deadline, fast_map, fork);
}

fn sync_fast_ids(fast_map: u64, tid: i64, creds: knix_policy::Credentials) {
    knix_linux_kernel::store_u64(fast_map + knix_linux_fast::S_IDS + 0, 1);
    knix_linux_kernel::store_u64(fast_map + knix_linux_fast::S_IDS + 8, tid as u64);
    knix_linux_kernel::store_u64(fast_map + knix_linux_fast::S_IDS + 16, creds.user.real);
    knix_linux_kernel::store_u64(fast_map + knix_linux_fast::S_IDS + 24, creds.user.effective);
    knix_linux_kernel::store_u64(fast_map + knix_linux_fast::S_IDS + 32, creds.group.real);
    knix_linux_kernel::store_u64(fast_map + knix_linux_fast::S_IDS + 40, creds.group.effective);
}

fn sync_fast_spans(fast_map: u64, memory: const knix_execution::GuestMemory&) {
    var count: i64 = 0;
    let push_span = fn[fast_map: u64](count: i64&, start: u64, limit: u64) {
        if count >= knix_linux_fast::MAX_SPANS || limit <= start { return; }
        let off = knix_linux_fast::S_SPANS + ((count * 16) as u64);
        knix_linux_kernel::store_u64(fast_map + off, start);
        knix_linux_kernel::store_u64(fast_map + off + 8, limit);
        count += 1;
    };
    push_span(count, knix_execution::STACK_BASE, knix_execution::STACK_TOP);
    for seg in memory.image.segments {
        if (seg.permissions & knix_execution::CAN_WRITE) == 0 { continue; }
        let pr = knix_execution::page_range(seg.address, seg.memory_size);
        push_span(count, pr.start, pr.limit);
    }
    for reg in memory.arena.regions {
        if (reg.permissions & knix_execution::CAN_WRITE) == 0 { continue; }
        push_span(count, reg.pages.start, reg.pages.limit);
    }
    knix_linux_kernel::store_u64(fast_map + knix_linux_fast::S_NUM_SPANS, count as u64);
}

fn sync_fast_files(fast_map: u64, table: const knix_resources::DescriptorTable&,
                   files: const knix_resources::VirtualFiles&, cached_fds: i64[knix_linux_fast::MAX_FILES]&) {
    let offsets = fast_map + knix_linux_fast::PAGE_SIZE;
    var count: i64 = 0;
    let limit = min(table.allocation_limit, knix_resources::FD_LIMIT);
    for fd_num in limit {
        let desc, found = knix_resources::describe(table, knix_resources::GuestFd { fd_num });
        if !found || desc.kind != .File || desc.references != 1 || (desc.status_flags & 0x200000) != 0 { continue; }
        // Only launch grants are copied into the worker's snapshot. Runtime
        // files share the descriptor kind but live after that byte range.
        if desc.resource < 0 || desc.resource >= knix_resources::snapshot_count(files) { continue; }
        let id = knix_resources::FileId { desc.resource };
        let foff = knix_linux_fast::S_FILES + ((count * 32) as u64);
        knix_linux_kernel::store_u64(fast_map + foff + 0, fd_num as u64);
        knix_linux_kernel::store_u64(fast_map + foff + 8, knix_resources::snapshot_offset(files, id) as u64);
        knix_linux_kernel::store_u64(fast_map + foff + 16, knix_resources::file_size(files, id) as u64);
        knix_linux_kernel::store_u64(fast_map + foff + 24, 0);
        knix_linux_kernel::store_u64(offsets + knix_linux_fast::O_POS + ((count * 8) as u64), desc.offset);
        knix_linux_kernel::store_u64(offsets + knix_linux_fast::O_DIRTY + ((count * 8) as u64), 0);
        cached_fds[count] = fd_num;
        count += 1;
        if count == knix_linux_fast::MAX_FILES { break; }
    }
    for i in count..knix_linux_fast::MAX_FILES { cached_fds[i] = -1; }
    knix_linux_kernel::store_u64(fast_map + knix_linux_fast::S_NUM_FILES, count as u64);
}

fn flush_fast_offsets(fast_map: u64, table: knix_resources::DescriptorTable&,
                      cached_fds: const i64[knix_linux_fast::MAX_FILES]&) {
    let offsets = fast_map + knix_linux_fast::PAGE_SIZE;
    for i in knix_linux_fast::MAX_FILES {
        let fd_num = cached_fds[i];
        if fd_num < 0 { break; }
        let dirty_addr = offsets + knix_linux_fast::O_DIRTY + ((i * 8) as u64);
        if knix_linux_kernel::load_u64(dirty_addr) == 0 { continue; }
        let pos = knix_linux_kernel::load_u64(offsets + knix_linux_fast::O_POS + ((i * 8) as u64));
        knix_linux_kernel::store_u64(dirty_addr, 0);
        if pos <= 0x7fffffffffffffff {
            knix_resources::seek(table, knix_resources::GuestFd { fd_num }, pos);
        }
    }
}

struct ProcStatus {
    file: knix_resources::FileId = knix_resources::FileId {},
    pid: i32 = 0,
    parent: i32 = 0,
    credentials: knix_policy::Credentials = knix_policy::Credentials {},
}

fn reserve_status(files: knix_resources::VirtualFiles&, path: const u8[:]) -> ProcStatus {
    // Room for eight 10-digit identity fields and two process IDs.
    let room: u8[256] = [0; 256];
    let id = files.records.len;
    if !knix_resources::add_runtime_file(files, path, room[..]) { return ProcStatus {}; }
    return ProcStatus { file: knix_resources::FileId { id } };
}

fn refresh_status(files: knix_resources::VirtualFiles&, status: ProcStatus&,
                  pid: i32, parent: i32, creds: knix_policy::Credentials) {
    if status.file.value < 0 ||
       (status.pid == pid && status.parent == parent && status.credentials == creds) { return; }
    let u = creds.user;
    let g = creds.group;
    let text = str("Name:\tkrun-job\nState:\tR (running)\nPid:\t", pid, "\nPPid:\t", parent,
                   "\nUid:\t", u.real, "\t", u.effective, "\t", u.saved, "\t", u.filesystem,
                   "\nGid:\t", g.real, "\t", g.effective, "\t", g.saved, "\t", g.filesystem,
                   "\nVmSize:\t4096 kB\nVmRSS:\t2048 kB\nNoNewPrivs:\t1\nSeccomp:\t2\nCapEff:\t0000000000000000\n");
    if knix_resources::update_runtime_file(files, status.file, text[..]) {
        status.pid = pid;
        status.parent = parent;
        status.credentials = creds;
    }
}

fn install_proc_mounts(files: knix_resources::VirtualFiles&, ro_mounts: const knix_ro_mount_io::HostMounts&) {
    var mountinfo: u8[>..] = [];
    var mounts: u8[>..] = [];
    let emit = fn[mountinfo: u8[>..]&, mounts: u8[>..]&,](id: u64, parent: u64, dev: u64, path: const u8[:],
                                                         kind: const u8[:], src: const u8[:], opts: const u8[:], sb: const u8[:]) {
        let maj = knix_stat::device_major(dev);
        let min = knix_stat::device_minor(dev);
        mountinfo.append(str(id, " ", parent, " ", maj, ":", min, " / ", path, " ", opts, " - ", kind, " ", src, " ", sb, "\n"));
        mounts.append(str(src, " ", path, " ", kind, " ", opts, " 0 0\n"));
    };
    emit(1, 1, 0, "/", "ramfs", "snapshot", "ro,nosuid,nodev", "ro");
    emit(2, 1, 1, "/dev", "tmpfs", "tmpfs", "ro,nosuid,noexec", "ro");
    emit(3, 2, 100, "/dev/pts", "devpts", "devpts", "ro,nosuid,noexec", "ro");
    emit(4, 1, 101, "/proc", "proc", "proc", "ro,nosuid,nodev,noexec", "ro");
    for i in ro_mounts.mounts.records.len {
        let dev = (i + 2) as u64;
        let mpath = knix_ro_mounts::mount_path(ro_mounts.mounts, i);
        let ro = ro_mounts.mounts.records[i].read_only;
        if ro {
            emit(5 + (i as u64), 1, dev, mpath, "ext4", "ro-dir", "ro,nosuid,nodev", "ro");
        } else {
            emit(5 + (i as u64), 1, dev, mpath, "ext4", "workspace", "rw,nosuid,nodev,noexec", "rw");
        }
    }
    knix_resources::add_runtime_file(files, "/proc/self/mountinfo", mountinfo[..]);
    knix_resources::add_runtime_file(files, "/proc/self/mounts", mounts[..]);
    knix_resources::add_runtime_file(files, "/proc/mounts", mounts[..]);
    knix_resources::add_runtime_file(files, "/proc/1/stat",
        "1 (krun-job) R 0 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1 4194304 512 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n");
    knix_resources::add_runtime_file(files, "/proc/1/cmdline", "krun-job\x00");
    knix_resources::add_runtime_file(files, "/proc/stat",
        "cpu  1 0 1 100 0 0 0 0 0 0\ncpu0 1 0 1 100 0 0 0 0 0 0\nbtime 1700000000\nprocesses 1\nprocs_running 1\nprocs_blocked 0\n");
    knix_resources::add_runtime_file(files, "/proc/uptime", "10.00 10.00\n");
    knix_resources::add_runtime_file(files, "/proc/meminfo",
        "MemTotal:        1048576 kB\nMemFree:          900000 kB\nMemAvailable:     900000 kB\nBuffers:               0 kB\nCached:                0 kB\n");
    knix_resources::add_runtime_file(files, "/proc/sys/user/max_user_namespaces", "0\n");
    knix_resources::add_runtime_file(files, "/sys/class/net/eth0/mtu", "1500\n");
}

fn switch_process(pool: knix_linux_procs::ProcessPool&, table: knix_resources::DescriptorTable&,
                  fs: knix_io::ProcessFs&, active_proc: i64&, next_proc: i64, max_fds: i64) {
    if active_proc == next_proc { return; }
    if active_proc >= 0 && active_proc < pool.entries.len && pool.entries[active_proc].alive {
        pool.entries[active_proc].bindings = knix_resources::bindings(table);
        knix_linux_procs::sync_fs_out(pool.entries[active_proc], fs);
    }
    knix_resources::activate_bindings(table, pool.entries[next_proc].bindings);
    knix_linux_procs::sync_fs_in(pool.entries[next_proc], fs);
    fs.fsize_limit = pool.entries[next_proc].limits.file_size.soft;
    fs.sigxfsz_hit = false;
    let soft_fds = pool.entries[next_proc].limits.open_files.soft;
    table.allocation_limit = if soft_fds < (max_fds as u64) { soft_fds as i64 } else { max_fds };
    active_proc = next_proc;
}

fn cancel_thread_waits(proc: knix_linux_procs::LinuxProcess&, slot: i64,
                       table: knix_resources::DescriptorTable&, ro_mounts: knix_ro_mount_io::HostMounts&,
                       sockets: knix_unix_sockets::UnixSockets&, pipe_rt: knix_linux_pipes::PipeRuntime&,
                       sock_rt: knix_linux_sockets::SocketRuntime&) {
    knix_linux_pipes::cancel_waits(pipe_rt, table, proc.pipe_wait[slot], proc.ready_wait[slot]);
    knix_linux_sockets::cancel_wait(sock_rt, table, ro_mounts, sockets, proc.sock_wait[slot]);
    proc.pipe_wait[slot] = -1;
    proc.ready_wait[slot] = -1;
    proc.sock_wait[slot] = -1;
    proc.accept_wait[slot] = -1;
    proc.child_wait[slot] = knix_linux_procs::ChildWait {};
    proc.lock_wait[slot] = knix_file_locks::LockWait {};
    proc.reply_restart[slot] = 0;
}

fn cancel_process_waits(proc: knix_linux_procs::LinuxProcess&, table: knix_resources::DescriptorTable&,
                        ro_mounts: knix_ro_mount_io::HostMounts&, sockets: knix_unix_sockets::UnixSockets&,
                        pipe_rt: knix_linux_pipes::PipeRuntime&, sock_rt: knix_linux_sockets::SocketRuntime&,
                        groups: knix_credential_store::GroupStore&, group_storage: slice_pool<u32>&,
                        keep_slot0_groups: bool) {
    for s in knix_execution::THREAD_LIMIT {
        cancel_thread_waits(proc, s, table, ro_mounts, sockets, pipe_rt, sock_rt);
        if proc.threads.entries[s].id != 0 && (!keep_slot0_groups || s != 0) {
            knix_credential_store::release_groups(groups, group_storage, proc.identities[s].supplementary);
        }
    }
}

fn do_fork(pool: knix_linux_procs::ProcessPool&, registry: knix_execution::ProcessRegistry&,
           table: knix_resources::DescriptorTable&, fs: knix_io::ProcessFs&,
           pipe_rt: knix_linux_pipes::PipeRuntime&, timer_rt: knix_linux_timers::TimerSignalRuntime&,
           shared_maps: knix_linux_shared::SharedMapTable&,
           groups: knix_credential_store::GroupStore&, proc_idx: i64, slot: i64,
           target: i32, pclone: knix_linux_procs::ProcessClone, deadline: i64, machine: u16,
           parked: bool&, backend_status: i32&) -> i64 {
    var live_procs: u64 = 0;
    for pe in registry.entries {
        if pe.pid != 0 && !pe.exited { live_procs += 1; }
    }
    if live_procs >= pool.entries[proc_idx].limits.processes.soft { return knix_abi::ERR_AGAIN; }
    let child_idx = knix_execution::free_process(registry);
    if child_idx < 0 { return knix_abi::ERR_AGAIN; }
    let want_pidfd = (pclone.flags & knix_linux_procs::CLONE_PIDFD) != 0;
    if want_pidfd && knix_resources::next_fd(table) < 0 { return knix_abi::ERR_MFILE; }
    if pool.entries[0].fast_map != 0 {
        knix_linux_kernel::store_u64(pool.entries[0].fast_map + knix_linux_fast::S_ENABLED, 0);
    }
    var host_child: i64 = 0;
    // shortcut: vfork / CLONE_VM|CLONE_VFORK uses COW address space while still blocking parent until execve/_exit.
    let st = knix_linux_calls::fork_process(target, machine, pclone.stack, deadline, host_child);
    if st < 0 { backend_status = st; return 0; }
    if host_child < 0 { return host_child; }
    knix_linux_procs::ensure_slot(pool, child_idx);
    let caller_tid = pool.entries[proc_idx].threads.entries[slot].id;
    let child_vpid = knix_execution::add_child(registry, proc_idx, child_idx, child_idx,
                                               if pclone.is_vfork { caller_tid } else { 0 }, caller_tid);
    var pidfd = knix_resources::INVALID_FD;
    if want_pidfd {
        pidfd = knix_linux_procs::open_pidfd(table, child_vpid, 0);
        if pidfd >= 0 { knix_futex::write_word(target, pclone.pidfd, pidfd as u32); }
    }
    pool.entries[proc_idx].bindings = knix_resources::bindings(table);
    knix_linux_procs::sync_fs_out(pool.entries[proc_idx], fs);
    let child_bindings = knix_resources::inherit_bindings(table, pidfd);
    pipe_rt.sigfds[child_idx].pending.clear();
    pipe_rt.sigfds[child_idx].has_fd = pipe_rt.sigfds[proc_idx].has_fd;
    knix_linux_timers::reset_process(timer_rt, child_idx);
    let parent_creds = pool.entries[proc_idx].identities[slot];
    knix_credential_store::retain_groups(groups, parent_creds.supplementary);
    let clear_tid = if (pclone.flags & knix_linux_procs::CLONE_CHILD_CLEARTID) != 0 { pclone.child_tid } else { 0 };
    var child_threads = knix_execution::ThreadGroup { next_id: child_vpid };
    knix_execution::add_thread(child_threads, 0, host_child as i32, clear_tid);
    child_threads.entries[0].scheduling = knix_execution::child_scheduling(pool.entries[proc_idx].threads.entries[slot].scheduling);
    pool.entries[child_idx] = knix_linux_procs::LinuxProcess {
        alive: true,
        host_pid: host_child as i32,
        fast_map: 0,
        bindings: child_bindings,
        cwd: pool.entries[proc_idx].cwd,
        cwd_len: pool.entries[proc_idx].cwd_len,
        exe: pool.entries[proc_idx].exe,
        exe_len: pool.entries[proc_idx].exe_len,
        comm: pool.entries[proc_idx].comm,
        umask: pool.entries[proc_idx].umask,
        memory: pool.entries[proc_idx].memory,
        threads: child_threads,
        actions: pool.entries[proc_idx].actions,
        limits: pool.entries[proc_idx].limits,
    };
    pool.entries[child_idx].identities[0] = parent_creds;
    knix_linux_shared::on_fork(shared_maps, pool, proc_idx, child_idx);
    if (pclone.flags & knix_linux_procs::CLONE_PARENT_SETTID) != 0 {
        knix_futex::write_word(target, pclone.parent_tid, child_vpid as u32);
    }
    if (pclone.flags & knix_linux_procs::CLONE_CHILD_SETTID) != 0 {
        knix_futex::write_word(host_child as i32, pclone.child_tid, child_vpid as u32);
    }
    if pclone.is_vfork {
        pool.entries[proc_idx].vfork_wait_slot = slot;
        pool.entries[proc_idx].vfork_child_slot = child_idx;
        pool.entries[proc_idx].vfork_child_pid = child_vpid;
        parked = true;
        return 0;
    }
    return child_vpid as i64;
}

fn do_execve<Fork>(pool: knix_linux_procs::ProcessPool&, registry: knix_execution::ProcessRegistry&,
                   files: const knix_resources::VirtualFiles&, ro_mounts: knix_ro_mount_io::HostMounts&,
                   table: knix_resources::DescriptorTable&, fs: knix_io::ProcessFs&,
                   sockets: knix_unix_sockets::UnixSockets&, pipe_rt: knix_linux_pipes::PipeRuntime&,
                   sock_rt: knix_linux_sockets::SocketRuntime&, groups: knix_credential_store::GroupStore&,
                   group_storage: slice_pool<u32>&, proc_idx: i64, slot: i64, target: i32,
                   path_addr: u64, argv_addr: u64, envp_addr: u64,
                   arena_bytes: u64, deadline: i64, machine: u16, fork: Fork,
                   replaced: bool&, is_execveat: bool = false, dirfd: u64 = 0, exec_flags: u64 = 0) -> i64 {
    replaced = false;
    var raw_path: u8[>..] = [];
    let plen = knix_linux_procs::read_cstring(target, pool.entries[proc_idx].memory, path_addr, knix_resources::MAX_PATH, raw_path);
    if plen < 0 { return plen; }
    if is_execveat {
        var resolved_at: u8[>..] = [];
        let rrc = knix_io::resolve_execveat_path(files, ro_mounts, table, fs, dirfd, raw_path[..], exec_flags, resolved_at);
        if rrc < 0 { return rrc; }
        raw_path.clear();
        raw_path.append(resolved_at[..]);
    }
    var arg_text: u8[>..] = [];
    var arg_starts: i64[>..] = [];
    var arg_lens: i64[>..] = [];
    let arc = knix_linux_procs::read_cstr_list(target, pool.entries[proc_idx].memory, argv_addr, arg_text, arg_starts, arg_lens);
    if arc < 0 { return arc; }
    if arg_starts.len == 0 {
        arg_starts.push(0);
        arg_lens.push(raw_path.len);
        arg_text.append(raw_path[..]);
    }
    var env_text: u8[>..] = [];
    var env_starts: i64[>..] = [];
    var env_lens: i64[>..] = [];
    let erc = knix_linux_procs::read_cstr_list(target, pool.entries[proc_idx].memory, envp_addr, env_text, env_starts, env_lens);
    if erc < 0 { return erc; }

    // Re-exec the current guest image (the interpreter after a shebang).
    // Resolve the link through the same guest grants as any other executable.
    var proc_fd: i64 = -1;
    if knix_io::match_proc_path(knix_io::current_cwd(fs), raw_path[..], registry.entries[proc_idx].pid, proc_fd) == 3 {
        if is_execveat && (exec_flags & 0x100) != 0 { return knix_abi::ERR_LOOP; }
        if fs.exe_path.len == 0 || fs.exe_path[0] != '/' { return knix_abi::ERR_NOENT; }
        raw_path.clear();
        raw_path.append(fs.exe_path[..]);
    }

    var image: u8[>..] = [];
    defer {
        knix_memory::release_pages(image[..]);
        image.clear();
    }
    var resolved: u8[>..] = [];
    let lrc = knix_linux_procs::load_exec_image(files, ro_mounts, knix_io::current_cwd(fs), raw_path[..],
                                                arg_text, arg_starts, arg_lens, image, resolved);
    if lrc < 0 { return lrc; }

    var program = knix_program::ProgramImage {};
    let read_interp = fn[ro_mounts: const knix_ro_mount_io::HostMounts&](path: const u8[:], out: u8[>..]&) -> bool {
        if path.len == 0 {
            knix_memory::release_pages(out[..]);
            out.clear();
            return true;
        }
        return knix_ro_mount_io::read_whole_file(ro_mounts, path, knix_execution::MAX_IMAGE_BYTES as i64, out);
    };
    let problem = knix_program::prepare_program_with(image, files, machine, program, read_interp);
    if problem.len != 0 { return knix_abi::ERR_NOEXEC; }

    attach_clock(image, machine, program.plan);
    var entropy: u8[16] = [0; 16];
    if !random_bytes(entropy[..]) { return knix_abi::ERR_IO; }
    var argv_views: const u8[:][knix_stack::MAX_ARG_COUNT] = [arg_text[0..0]; knix_stack::MAX_ARG_COUNT];
    for i in arg_starts.len { argv_views[i] = arg_text[arg_starts[i]..arg_starts[i] + arg_lens[i]]; }
    var env_views: const u8[:][knix_stack::MAX_ARG_COUNT] = [env_text[0..0]; knix_stack::MAX_ARG_COUNT];
    for i in env_starts.len { env_views[i] = env_text[env_starts[i]..env_starts[i] + env_lens[i]]; }
    var stack: u8[>..] = [];
    defer {
        knix_memory::release_pages(stack[..]);
        stack.clear();
    }
    let creds = pool.entries[proc_idx].identities[slot];
    let sp = knix_stack::build_stack_env(argv_views[..arg_starts.len], env_views[..env_starts.len],
                                         resolved[..], program.plan, entropy[..], stack, creds);
    let stack_limit = min(pool.entries[proc_idx].limits.stack.soft, knix_execution::STACK_SIZE);
    if sp == 0 || (stack.len as u64) > stack_limit { return knix_abi::ERR_2BIG; }
    let stack_pages = (stack_limit + knix_execution::PAGE_SIZE - 1) & ~(knix_execution::PAGE_SIZE - 1);
    let new_stack_base = knix_execution::STACK_TOP - stack_pages;
    let now_ms = knix_platform::knix_monotonic_ms();
    let rem_ms = if now_ms >= 0 && deadline > now_ms { deadline - now_ms } else { 5000 };
    let exec_cpu_secs = ((rem_ms + 1999) / 1000) as u64;

    var new_fast_base: u64 = 0;
    var new_fast_map: u64 = 0;
    let new_child = start_traced(program, image, stack, sp, files, arena_bytes, deadline, machine,
                                 new_fast_base, new_fast_map, fork, false,
                                 new_stack_base, stack_pages, exec_cpu_secs);
    if new_child < 0 { return knix_abi::ERR_NOEXEC; }

    // Commit point: replace old worker image with new worker while keeping vpid & non-cloexec fds.
    let proc: knix_linux_procs::LinuxProcess& = pool.entries[proc_idx];
    if slot != 0 {
        knix_credential_store::retain_groups(groups, creds.supplementary);
        knix_credential_store::release_groups(groups, group_storage, proc.identities[0].supplementary);
        proc.identities[0] = creds;
    }
    cancel_process_waits(proc, table, ro_mounts, sockets, pipe_rt, sock_rt, groups, group_storage, true);
    proc.bindings = knix_resources::bindings(table);
    knix_linux_procs::sync_fs_out(proc, fs);
    knix_linux_procs::stop_workers(proc);
    knix_linux_procs::close_cloexec_fds(proc, table, ro_mounts, sockets, registry.entries[proc_idx].pid);
    proc.host_pid = new_child as i32;
    proc.fast_map = 0;
    proc.memory = knix_execution::GuestMemory { image: program.plan, stack_base: new_stack_base, arena_limit: arena_bytes };
    knix_linux_procs::reset_actions_on_exec(proc.actions);
    let self_vpid = registry.entries[proc_idx].pid;
    proc.threads = knix_execution::ThreadGroup { next_id: self_vpid };
    knix_execution::add_thread(proc.threads, 0, new_child as i32, 0);
    proc.previous_slot = 0;
    knix_linux_procs::set_proc_exe(proc, resolved[..]);
    knix_linux_procs::sync_fs_in(proc, fs);
    knix_resources::activate_bindings(table, proc.bindings);
    if knix_execution::exec_process(registry, proc_idx, proc_idx) {
        knix_linux_procs::wake_vfork_parent(pool, proc_idx);
    }
    replaced = true;
    return 0;
}

fn execute<Fork>(pid: i32, deadline: i64, plan: const knix_execution::LoadPlan&,
                 grants: knix_policy::GrantSet, files: knix_resources::VirtualFiles&,
                 ro_mounts: knix_ro_mount_io::HostMounts&, has_stdin: bool, stdin_bytes: const u8[:],
                 use_tty: bool, exe_path: const u8[:], machine: u16,
                 scheduling: knix_limit_calls::SchedulingGrant, credentials: knix_policy::Credentials,
                 child_signals: bool, fast_base: u64, fast_map: u64, fork: Fork,
                 initial_cwd: const u8[:],
                 net_cfg: knix_net_config::NetConfig,
                 live_stdin: bool,
                 checkpoint_out: const u8[:],
                 has_restored: bool,
                 restored_state: const knix_snapshot::RestoredState&) -> i64 {
    var process = knix_execution::GuestProcess {};
    knix_execution::start_process(process);
    var frame: u64[7] = [0; 7];
    var buffer: u8[>..] = [];
    buffer.resize(65536, 0);
    let max_fds = knix_limit_calls::fd_limit(scheduling);
    let arena_bytes = knix_limit_calls::arena_bytes(scheduling);
    var table = knix_resources::DescriptorTable { allocation_limit: max_fds };
    var fs = knix_io::ProcessFs {};
    fs.stdin_data.append(stdin_bytes);
    var pipes = knix_pipes::Pipes {};
    var pipe_rt = knix_linux_pipes::PipeRuntime {};
    var terminals = knix_terminals::Terminals {};
    var timer_rt = knix_linux_timers::TimerSignalRuntime {};
    knix_linux_timers::ensure(timer_rt, 0);
    var host_tty = knix_linux_tty::HostTty {};
    var host_tty_idx: i64 = -1;
    var host_stdin = knix_linux_tty::HostTty {};
    var live_stdin_pipe: i64 = -1;
    var sockets = knix_unix_sockets::UnixSockets {};
    var sock_rt = knix_linux_sockets::SocketRuntime {};
    var net_rt = knix_linux_net::NetRuntime { cfg: net_cfg };
    defer knix_linux_net::close_all(net_rt);
    var shared_maps = knix_linux_shared::SharedMapTable { machine: machine, deadline: deadline };
    defer knix_linux_shared::close_all(shared_maps);
    var ro_map_cache = knix_pages::RoMapCache {};
    var xattr_store = knix_linux_xattrs::XattrStore {};
    var output_left = grants.output_limit;
    defer {
        knix_linux_terminals::flush_host_tty(host_tty, terminals, output_left, deadline);
        knix_linux_tty::close_host_tty(host_tty);
    }
    var groups = knix_credential_store::GroupStore {};
    var group_storage = slice_pool<u32> {};
    var priorities: knix_execution::PriorityThread[knix_execution::THREAD_LIMIT] =
        [knix_execution::PriorityThread {}; knix_execution::THREAD_LIMIT];
    var futex_vectors = knix_execution::FutexVectorStorage {};
    let proc_limit_val = knix_limit_calls::process_limit(scheduling);
    var init_limits = knix_limits::Limits {
        processes: knix_limits::Limit { proc_limit_val as u64, proc_limit_val as u64 },
        open_files: knix_limits::Limit { max_fds as u64, max_fds as u64 },
    };
    knix_limit_calls::initialize_scheduling(init_limits, scheduling);
    var registry = knix_execution::ProcessRegistry { process_limit: proc_limit_val };
    knix_execution::start_group(registry, init_limits);
    var gp_env: u8[>..] = [];
    if env("KNIX_GUEST_PID", gp_env) && gp_env[..] == "2" {
        registry.entries[0].pid = 2;
        registry.entries[0].pgid = 2;
        registry.entries[0].sid = 2;
        registry.next_id = 3;
    }

    var pool = knix_linux_procs::ProcessPool {};
    knix_linux_procs::ensure_slot(pool, 0);
    defer {
        for i in pool.entries.len {
            knix_linux_procs::stop_workers(pool.entries[i]);
        }
    }
    pool.entries[0].alive = true;
    pool.entries[0].host_pid = pid;
    pool.entries[0].fast_map = fast_map;
    if has_restored {
        pool.entries[0].memory = restored_state.memory;
    } else {
        pool.entries[0].memory = knix_execution::GuestMemory { image: plan, arena_limit: arena_bytes };
    }
    var eff_ckpt: u8[>..] = [];
    if checkpoint_out.len > 0 { eff_ckpt.append(checkpoint_out); }
    else { let _ = env("KNIX_CHECKPOINT_OUT", eff_ckpt); }
    knix_ro_mount_io::set_memfd_budget(ro_mounts, arena_bytes);
    pool.entries[0].limits = init_limits;
    pool.entries[0].identities[0] = credentials;
    var self_status = reserve_status(files, "/proc/self/status");
    var init_status = reserve_status(files, "/proc/1/status");
    knix_execution::add_thread(pool.entries[0].threads, 0, pid, 0);
    knix_linux_procs::set_proc_exe(pool.entries[0], exe_path);
    knix_linux_procs::sync_fs_in(pool.entries[0], fs);
    knix_io::set_cwd(fs, initial_cwd);
    knix_linux_procs::sync_fs_out(pool.entries[0], fs);
    fs.self_pid = registry.entries[0].pid;
    if use_tty {
        host_tty_idx = knix_linux_terminals::attach_host_tty(host_tty, terminals, table, registry.entries[0]);
    } else {
        if live_stdin {
            let p_slot = knix_pipes::unused_slot(table);
            if p_slot >= 0 {
                knix_pipes::reset(pipes, p_slot);
                pipes.buffers[p_slot].host_writer = true;
                knix_resources::install_at(table, knix_resources::GuestFd { 0 }, .PipeRead, p_slot, false, 0);
                host_stdin.active = true;
                live_stdin_pipe = p_slot;
            }
        } else {
            // Always reserve fd 0 (empty EOF stream when no stdin provided) so POSIX/libuv apps never receive fd 0 from socket()/epoll().
            knix_resources::install_at(table, knix_resources::GuestFd { 0 }, .Input, 0, false, 0);
        }
        knix_io::install_streams(table, grants);
    }
    if has_restored {
        knix_snapshot::restore_open_fds(restored_state, table, ro_mounts);
    }
    pool.entries[0].bindings = knix_resources::bindings(table);

    var active_proc: i64 = 0;
    var proc_cursor: i64 = 0;
    var idle_spins: i64 = 0;
    var realtime_enabled = false;
    var deadline_enabled = false;
    var realtime_queue = knix_execution::RunQueue {};
    var fair_enabled = false;
    var fair_floor: i64 = 0;
    var fast_ids_dirty = true;
    var fast_spans_dirty = true;
    var fast_files_dirty = true;
    var last_fast_slot: i64 = -1;
    var cached_fds: i64[knix_linux_fast::MAX_FILES] = [-1; knix_linux_fast::MAX_FILES];
    if fast_map != 0 {
        let snap = if knix_resources::snapshot_bytes(files).len > 0 { fast_base + knix_linux_fast::SNAPSHOT_OFFSET } else { 0 };
        knix_linux_kernel::store_u64(fast_map + knix_linux_fast::S_SNAPSHOT, snap);
    }
    var zeros_reclaimed = false;
    let exec_start_ms = knix_platform::knix_monotonic_ms();

    while process.state == knix_execution::READY {
        let now = knix_platform::knix_monotonic_ms();
        if now < 0 {
            report_backend("cannot read monotonic clock", now);
            knix_execution::finish_process(process, 125);
            break;
        }
        if !zeros_reclaimed && exec_start_ms >= 0 && now - exec_start_ms >= 200 {
            let _ = trim_memory();
            knix_memory::reclaim_zero_pages();
            zeros_reclaimed = true;
        }
        // Each traced guest group has its own PGID. Host cancellation reaches
        // the supervisor, even when guest init is parked in wait or nanosleep.
        if os::is_cancelled() && pool.entries[0].alive {
            os::reset_cancel();
            let init = pool.entries[0].host_pid;
            var blocked: u64 = 0;
            if pool.entries[0].actions.handlers[15] == 0 &&
               knix_ptrace::get_mask(init,blocked) == 0 && (blocked & knix_execution::signal_bit(15)) == 0 {
                knix_execution::finish_process(process,143);
                break;
            }
            let _ = knix_linux_signal::send(init,0,15);
        }
        if now >= deadline {
            report("guest timed out");
            knix_execution::finish_process(process, 124);
            break;
        }
        if eff_ckpt.len > 0 && pool.entries[0].alive {
            let req_p = str(eff_ckpt[..], ".req");
            if knix_snapshot::file_exists_linux(req_p[..]) {
                knix_snapshot::unlink_linux(req_p[..]);
                let cslot = if pool.entries[0].previous_slot >= 0 { pool.entries[0].previous_slot } else { 0 };
                let ctid = pool.entries[0].threads.entries[cslot].kernel_id;
                if pool.entries[0].threads.entries[cslot].reply_pending {
                    let crst = if pool.entries[0].reply_restart[cslot] != 0 { pool.entries[0].reply_restart[cslot] }
                               else { knix_futex::restart_call(pool.entries[0].threads.entries[cslot].reply_futex) };
                    pool.entries[0].reply_restart[cslot] = 0;
                    if pool.entries[0].threads.entries[cslot].reply == knix_linux_terminals::RESTART_DIRECT {
                        let _ = knix_linux_calls::rewind(ctid, machine);
                    } else {
                        let _ = knix_linux_calls::reply(ctid, machine, pool.entries[0].threads.entries[cslot].reply, crst);
                    }
                    pool.entries[0].threads.entries[cslot].reply_pending = false;
                }
                let blocked_in_syscall = pool.entries[0].threads.entries[cslot].wait.order != 0 ||
                                         knix_linux_procs::is_thread_waiting(pool.entries[0], cslot) ||
                                         knix_linux_timers::is_thread_waiting(timer_rt, 0, cslot);
                let cerr = knix_snapshot::capture_checkpoint(pool.entries[0].host_pid, machine,
                                                             pool.entries[0], fs, table, ro_mounts,
                                                             net_rt, eff_ckpt[..], blocked_in_syscall);
                if cerr != .Ok {
                    let msg = if cerr == .ActiveExternalSocket { "ERR:ActiveExternalSocket\n" } else { "ERR:CheckpointFailed\n" };
                    let _ = knix_snapshot::write_file_atomic_linux(str(eff_ckpt[..], ".err"), msg);
                } else {
                    let pause_p = str(eff_ckpt[..], ".pause");
                    if knix_snapshot::file_exists_linux(pause_p[..]) {
                        knix_snapshot::unlink_linux(pause_p[..]);
                        knix_execution::finish_process(process, 0);
                        break;
                    }
                }
            }
        }
        for p_i in pool.entries.len {
            if !pool.entries[p_i].alive || registry.entries[p_i].stopped { continue; }
            if knix_linux_timers::expire_process_timers(timer_rt, p_i, pool.entries[p_i].threads, pool.entries[p_i].actions) {
                registry.entries[p_i].kill_pending = true;
            }
            if pipe_rt.sigfds[p_i].has_fd {
                let wmask = knix_linux_pipes::sigfd_watch_mask(table, pool.entries[p_i].bindings, p_i == active_proc);
                if wmask != 0 {
                    var sitem = knix_execution::PendingSignal {};
                    while knix_linux_timers::take_for_sigfd(timer_rt, p_i, pool.entries[p_i].actions, wmask, sitem) {
                        knix_linux_pipes::enqueue_sigfd(pipe_rt, p_i, sitem);
                    }
                }
            }
        }
        var killed_root = false;
        for p_i in pool.entries.len {
            if !pool.entries[p_i].alive || !registry.entries[p_i].kill_pending { continue; }
            registry.entries[p_i].kill_pending = false;
            knix_linux_shared::cleanup_process_robust(shared_maps, pool, p_i);
            knix_linux_shared::on_process_clear(shared_maps, pool, p_i, true);
            if p_i == 0 {
                knix_execution::finish_process(process, 128 + 9);
                killed_root = true;
                break;
            }
            switch_process(pool, table, fs, active_proc, p_i, max_fds);
            let k_vpid = registry.entries[p_i].pid;
            let k_sid = registry.entries[p_i].sid;
            cancel_process_waits(pool.entries[p_i], table, ro_mounts, sockets, pipe_rt, sock_rt, groups, group_storage, false);
            pool.entries[p_i].bindings = knix_resources::bindings(table);
            knix_linux_procs::finish_child_process(registry, pool, p_i,
                                                   knix_execution::ProcessExit { value: 9, signaled: true },
                                                   table, ro_mounts, sockets, pipe_rt, timer_rt);
            knix_linux_terminals::on_process_exit(terminals, table, registry, pool, pipe_rt, timer_rt, k_vpid, k_sid, -1, host_tty_idx);
            active_proc = -1;
        }
        if killed_root { break; }
        if host_tty.active {
            knix_linux_terminals::service_host_tty(host_tty, terminals, registry, pool, table, pipe_rt, timer_rt, active_proc, output_left, deadline);
        }
        if live_stdin_pipe >= 0 {
            if !host_stdin.eof {
                let room = min(4096, knix_pipes::CAPACITY - knix_pipes::available(pipes, live_stdin_pipe));
                if room > 0 {
                    var sbuf: u8[4096] = [0; 4096];
                    let got = knix_linux_tty::poll_read_stdin(host_stdin, sbuf[..room]);
                    if got > 0 { let _ = knix_pipes::append(pipes, live_stdin_pipe, sbuf[..got]); }
                }
            }
            if host_stdin.eof || !knix_pipes::has_end(table, live_stdin_pipe, .PipeRead) {
                pipes.buffers[live_stdin_pipe].host_writer = false;
                host_stdin.active = false;
                live_stdin_pipe = -1;
            }
        }
        for p_i in pool.entries.len {
            if !pool.entries[p_i].alive || registry.entries[p_i].stopped { continue; }
            knix_linux_timers::wake_and_deliver(timer_rt, p_i, pool.entries[p_i].host_pid, pool.entries[p_i].threads,
                                                pool.entries[p_i].actions, pool.entries[p_i].memory, pool.entries[p_i].reply_restart);
        }
        let multi_proc = knix_linux_procs::active_count(pool) > 1;
        let p0_slot = if pool.entries[0].previous_slot >= 0 { pool.entries[0].previous_slot } else { 0 };
        let single_ready = !multi_proc && !host_tty.active && live_stdin_pipe < 0 && pool.entries[0].alive &&
                           !registry.entries[0].stopped && !registry.entries[0].kill_pending &&
                           pool.entries[0].threads.active == 1 &&
                           pool.entries[0].threads.entries[p0_slot].id != 0 &&
                           pool.entries[0].threads.entries[p0_slot].wait.order == 0 &&
                           !knix_linux_procs::is_thread_waiting(pool.entries[0], p0_slot) &&
                           !knix_linux_timers::is_thread_waiting(timer_rt, 0, p0_slot) &&
                           !knix_linux_timers::process_has_armed_timers(timer_rt, 0) &&
                           !knix_linux_pipes::has_waits(pipe_rt) &&
                           !knix_linux_sockets::has_waits(sock_rt) &&
                           !realtime_enabled && !fair_enabled && !deadline_enabled;
        var reserved = knix_execution::DeadlineChoice {};
        var proc_idx: i64 = -1;
        var slot: i64 = -1;
        if single_ready {
            proc_idx = 0;
            slot = p0_slot;
            switch_process(pool, table, fs, active_proc, 0, max_fds);
        } else {
            if multi_proc && pool.entries[0].fast_map != 0 {
                knix_linux_kernel::store_u64(pool.entries[0].fast_map + knix_linux_fast::S_ENABLED, 0);
            }
            let wall_ms = time_ns() / knix_linux_clock::NANOS_PER_MILLISECOND;
            var wake_err: i32 = 0;
            for p_i in pool.entries.len {
                if !pool.entries[p_i].alive || registry.entries[p_i].stopped { continue; }
                knix_execution::expire_futex(pool.entries[p_i].threads, now, knix_abi::ERR_TIMEDOUT, wall_ms);
                let inter = knix_signals::wake_interrupted_waiters(pool.entries[p_i].threads, pool.entries[p_i].actions);
                if inter < 0 { wake_err = inter; break; }
                let cw = knix_linux_procs::wake_child_waiters(registry, pool, table, p_i);
                if cw < 0 { wake_err = cw; break; }
                let lw = knix_linux_procs::wake_lock_waiters(pool, ro_mounts.locks, p_i);
                if lw < 0 { wake_err = lw; break; }
                for t in knix_execution::THREAD_LIMIT {
                    let listener = pool.entries[p_i].accept_wait[t];
                    if listener < 0 { continue; }
                    let tid = pool.entries[p_i].threads.entries[t].kernel_id;
                    var reply = knix_linux_terminals::RESTART_DIRECT;
                    if !net_rt.slots[listener].active { reply = knix_abi::ERR_BADF; }
                    else if knix_linux_net::h_poll_in(net_rt.slots[listener].host_fd,0) == 0 {
                        var pending: u64 = 0;
                        var sig: i64 = 0;
                        for shared in 2 {
                            let status = knix_linux_signal::pending(tid, shared as i32, pending);
                            if status < 0 { wake_err = status; break; }
                            sig = knix_execution::interrupting_signal(pool.entries[p_i].actions,pending);
                            if sig != 0 { break; }
                        }
                        if sig == 0 { continue; }
                        reply = if (pool.entries[p_i].actions.flags[sig] & knix_execution::RESTART) != 0 {
                            knix_abi::RESTART_SYSCALL
                        } else { knix_abi::ERR_INTR };
                    }
                    pool.entries[p_i].accept_wait[t] = -1;
                    pool.entries[p_i].threads.entries[t].reply = reply;
                    pool.entries[p_i].threads.entries[t].reply_pending = true;
                }
                if knix_linux_sockets::has_waits(sock_rt) {
                    switch_process(pool, table, fs, active_proc, p_i, max_fds);
                    let sw = knix_linux_sockets::wake_waiters(p_i, pool.entries[p_i].host_pid, pool.entries[p_i].threads,
                                                              pool.entries[p_i].actions, pool.entries[p_i].memory, table,
                                                              ro_mounts, sockets, sock_rt, pool.entries[p_i].identities[..],
                                                              registry.entries[p_i].pid, pool.entries[p_i].sock_wait,
                                                              pool.entries[p_i].reply_restart);
                    if sw < 0 { wake_err = sw; break; }
                }
                if knix_linux_pipes::has_waits(pipe_rt) || pipe_rt.polls.registrations.len > 0 {
                    switch_process(pool, table, fs, active_proc, p_i, max_fds);
                    knix_linux_net::sample_events(net_rt,pipe_rt.net_events[..]);
                    let pw = knix_linux_pipes::wake_waiters(p_i, pool.entries[p_i].host_pid, pool.entries[p_i].threads,
                                                            pool.entries[p_i].actions, pool.entries[p_i].memory, table,
                                                            pipes, terminals, sockets, pipe_rt, pool.entries[p_i].pipe_wait,
                                                            pool.entries[p_i].ready_wait, pool.entries[p_i].reply_restart,
                                                            now, machine);
                    knix_linux_terminals::drain_pipe_notices(registry, pool, table, pipe_rt, timer_rt, p_i);
                    if pw < 0 { wake_err = pw; break; }
                }
            }
            if wake_err < 0 {
                report_backend("cannot inspect guest pending signals", wake_err);
                knix_execution::finish_process(process, 125);
                break;
            }
            if !multi_proc {
                if !registry.entries[0].stopped {
                    proc_idx = 0;
                    switch_process(pool, table, fs, active_proc, 0, max_fds);
                    let p0: knix_linux_procs::LinuxProcess& = pool.entries[0];
                    let now_ns = if deadline_enabled { clock_ns() } else { 0 };
                    knix_execution::snapshot_priority(p0.threads, priorities[..], now_ns);
                    knix_execution::inherit_priorities(priorities[..]);
                    let ranked = priorities[..];
                    let priority = fn[ranked: const knix_execution::PriorityThread[:]](s: i64) -> i32 { return ranked[s].effective; };
                    var mask: u64 = 0;
                    if realtime_enabled || fair_enabled || deadline_enabled {
                        for index in knix_execution::THREAD_LIMIT {
                            let entry: knix_execution::GuestThread& = p0.threads.entries[index];
                            let ready = entry.id != 0 && entry.wait.order == 0 && !knix_linux_procs::is_thread_waiting(p0, index) &&
                                        !knix_linux_timers::is_thread_waiting(timer_rt, 0, index);
                            if ready { mask |= (1 as u64) << index; }
                            if realtime_enabled {
                                knix_execution::observe_runnable(realtime_queue, entry.run_position, priority(index), ready && ranked[index].deadline_source < 0);
                            }
                        }
                    }
                    if deadline_enabled {
                        reserved = knix_execution::schedule_deadline_threads(p0.threads, mask, now_ns, p0.previous_slot, priorities[..]);
                        reserved.active_bandwidth += knix_execution::inherited_deadline_bandwidth(priorities[..]);
                    }
                    slot = reserved.slot;
                    if slot < 0 {
                        let waiting_mask = fn[p0: const knix_linux_procs::LinuxProcess&, timer_rt: const knix_linux_timers::TimerSignalRuntime&, mask: u64, deadline_enabled: bool](s: i64) -> bool {
                            return (!deadline_enabled || (mask & ((1 as u64) << s)) != 0) &&
                                   !knix_linux_procs::is_thread_waiting(p0, s) &&
                                   !knix_linux_timers::is_thread_waiting(timer_rt, 0, s);
                        };
                        slot = knix_execution::choose_ready_thread(p0.threads, waiting_mask, priority);
                    }
                    if fair_enabled {
                        var cohort = knix_execution::FairCohort {};
                        knix_execution::collect_fair_threads(p0.threads, mask, priority, fair_floor, cohort);
                        if cohort.total_weight > 0 {
                            let eligibility = knix_execution::fair_eligible_until(cohort, fair_floor);
                            fair_floor = cohort.minimum_ns;
                            if reserved.slot < 0 && slot >= 0 && priority(slot) == 0 {
                                let protected = knix_execution::protect_fair_thread(p0.threads, p0.previous_slot);
                                let candidate, _ = knix_execution::choose_fair_thread(p0.threads, eligibility, protected);
                                slot = if candidate >= 0 { candidate } else { p0.previous_slot };
                            }
                        }
                    }
                }
            } else {
                let nprocs = pool.entries.len;
                for off in nprocs {
                    let cand = (proc_cursor + 1 + off) % nprocs;
                    if !pool.entries[cand].alive || registry.entries[cand].stopped { continue; }
                    let p: knix_linux_procs::LinuxProcess& = pool.entries[cand];
                    let check_ready = fn[p: const knix_linux_procs::LinuxProcess&, timer_rt: const knix_linux_timers::TimerSignalRuntime&, cand: i64](s: i64) -> bool {
                        return !knix_linux_procs::is_thread_waiting(p, s) &&
                               !knix_linux_timers::is_thread_waiting(timer_rt, cand, s);
                    };
                    let t_slot = knix_execution::next_ready_thread(p.threads, check_ready);
                    if t_slot >= 0 {
                        if active_proc >= 0 && active_proc != cand && shared_maps.file_region_count > 0 {
                            knix_linux_shared::sync_process_file_maps(shared_maps, pool, active_proc);
                        }
                        proc_idx = cand;
                        slot = t_slot;
                        proc_cursor = cand;
                        switch_process(pool, table, fs, active_proc, cand, max_fds);
                        break;
                    }
                }
            }
        }
        if slot < 0 {
            if !pool.entries[0].alive || pool.entries[0].threads.active == 0 {
                knix_execution::finish_process(process, pool.entries[0].threads.last_status);
                break;
            }
            if reserved.release_ns != knix_execution::DEADLINE_CLOCK_LIMIT {
                knix_linux_trace::pause(false, min(1_000_000, max(1, reserved.release_ns - clock_ns())));
            } else {
                idle_spins += 1;
                if !zeros_reclaimed && idle_spins == 1 {
                    let _ = trim_memory();
                    knix_memory::reclaim_zero_pages();
                    zeros_reclaimed = true;
                }
                let pause_ns: i64 = if idle_spins <= 40 { 50_000 } else if idle_spins <= 80 { 200_000 } else { 1_000_000 };
                knix_linux_trace::pause(false, pause_ns);
            }
            continue;
        }
        idle_spins = 0;
        knix_execution::advance_thread_cursor(pool.entries[proc_idx].threads, slot);
        let thread = pool.entries[proc_idx].threads.entries[slot];
        let target = thread.kernel_id;
        let host_group = pool.entries[proc_idx].host_pid;
        let self_vpid = registry.entries[proc_idx].pid;
        // Each turn observes the scheduled guest's current IDs. PID 1 keeps
        // the initial process's credentials even while a child runs.
        refresh_status(files, self_status, self_vpid, registry.entries[proc_idx].parent,
                       pool.entries[proc_idx].identities[slot]);
        refresh_status(files, init_status, 1, 0, pool.entries[0].identities[0]);
        if thread.reply_pending {
            let restart = if pool.entries[proc_idx].reply_restart[slot] != 0 { pool.entries[proc_idx].reply_restart[slot] }
                          else { knix_futex::restart_call(thread.reply_futex) };
            pool.entries[proc_idx].reply_restart[slot] = 0;
            let reply = if thread.reply == knix_linux_terminals::RESTART_DIRECT {
                knix_linux_calls::rewind(target, machine)
            } else {
                knix_linux_calls::reply(target, machine, thread.reply, restart)
            };
            if reply < 0 {
                report_backend("cannot wake guest thread", reply);
                knix_execution::finish_process(process, 125);
                break;
            }
            pool.entries[proc_idx].threads.entries[slot].reply_pending = false;
        }
        pool.entries[proc_idx].previous_slot = slot;
        let schedulable = !multi_proc && fair_enabled && pool.entries[proc_idx].threads.entries[slot].fair_position.runnable;
        let round_robin = !multi_proc && thread.scheduling.policy == .RoundRobin;
        let deadline_task = !multi_proc && knix_execution::has_deadline_job(thread);
        let reservation = knix_execution::running_deadline_parameters(thread);
        let charge_rate = knix_execution::deadline_charge_rate(reservation, reserved.active_bandwidth);
        let metered = schedulable || round_robin || deadline_task;
        if schedulable { knix_execution::start_fair(pool.entries[proc_idx].threads.entries[slot].fair_position, thread.scheduling); }
        let competing = multi_proc || pool.entries[proc_idx].threads.active > 1;
        var slice = if deadline_task { knix_execution::deadline_slice(knix_execution::deadline_job(pool.entries[proc_idx].threads.entries[slot]), charge_rate) }
                    else if competing && schedulable { pool.entries[proc_idx].threads.entries[slot].fair_position.remaining_ns }
                    else if competing && round_robin { pool.entries[proc_idx].threads.entries[slot].run_position.remaining_ns } else { 0 };
        let quantum = if competing && !schedulable { knix_execution::NORMAL_QUANTUM_MS as i32 } else { 0 };
        if thread.delivery != 0 { knix_execution::deliver_signal(pool.entries[proc_idx].actions, thread.delivery); }
        let meter = if metered { knix_linux_trace::open_task_runtime(target) } else { -1 };
        let cpu_start = knix_linux_trace::task_runtime(meter);
        let wall_start = if metered { clock_ns() } else { 0 };
        let next_check = if deadline_task && reservation.reclaim { min(reserved.release_ns, reserved.inactive_at_ns) }
                         else { reserved.release_ns };
        if next_check != knix_execution::DEADLINE_CLOCK_LIMIT {
            let until_check = max(1, next_check - clock_ns());
            if slice == 0 || until_check < slice { slice = until_check; }
        }
        let mono_for_slice = clock_ns();
        let real_for_slice = time_ns();
        for p_i in pool.entries.len {
            if !pool.entries[p_i].alive || registry.entries[p_i].stopped { continue; }
            let wake_ns = knix_linux_timers::next_wakeup_ns(timer_rt, p_i, mono_for_slice, real_for_slice);
            if wake_ns > 0 && (slice == 0 || wake_ns < slice) { slice = wake_ns; }
        }
        let sock_wake_ns = knix_linux_sockets::next_wakeup_ns(sock_rt, mono_for_slice);
        if sock_wake_ns > 0 && (slice == 0 || sock_wake_ns < slice) { slice = sock_wake_ns; }
        let p_fast_map = pool.entries[proc_idx].fast_map;
        if p_fast_map != 0 {
            let can_fast = single_ready && proc_idx == 0 && thread.delivery == 0;
            if can_fast {
                if fast_ids_dirty || slot != last_fast_slot {
                    sync_fast_ids(p_fast_map, thread.id, pool.entries[0].identities[slot]);
                    fast_ids_dirty = false;
                    last_fast_slot = slot;
                }
                if fast_spans_dirty {
                    sync_fast_spans(p_fast_map, pool.entries[0].memory);
                    fast_spans_dirty = false;
                }
                if fast_files_dirty {
                    sync_fast_files(p_fast_map, table, files, cached_fds);
                    fast_files_dirty = false;
                }
                knix_linux_kernel::store_u64(p_fast_map + knix_linux_fast::S_ENABLED, 1);
            } else {
                knix_linux_kernel::store_u64(p_fast_map + knix_linux_fast::S_ENABLED, 0);
            }
        }
        let event = knix_linux_trace::next(host_group, target, deadline, frame[..], thread.delivery, quantum,
                                           machine == knix_elf::AARCH64, slice, child_signals, now);
        if p_fast_map != 0 && proc_idx == 0 { flush_fast_offsets(p_fast_map, table, cached_fds); }
        if metered {
            let wall_elapsed = max(0, clock_ns() - wall_start);
            let cpu_end = knix_linux_trace::task_runtime(meter);
            knix_linux_trace::close_task_runtime(meter);
            let elapsed = if cpu_start >= 0 && cpu_end >= cpu_start && cpu_end > 0 { cpu_end - cpu_start } else { wall_elapsed };
            if deadline_task {
                if knix_execution::consume_deadline(knix_execution::deadline_job(pool.entries[proc_idx].threads.entries[slot]), elapsed, charge_rate) &&
                   reservation.notify_overrun {
                    knix_linux_signal::send(host_group, 0, knix_execution::SIG_XCPU as i32);
                }
            } else if round_robin {
                if knix_execution::consume_round_robin(pool.entries[proc_idx].threads.entries[slot].run_position, elapsed) {
                    knix_execution::append_runnable(realtime_queue, pool.entries[proc_idx].threads.entries[slot].run_position);
                }
            } else {
                knix_execution::consume_fair(pool.entries[proc_idx].threads.entries[slot].fair_position, thread.scheduling, elapsed);
            }
        }
        pool.entries[proc_idx].threads.entries[slot].delivery = 0;
        if event == 1 && machine == knix_elf::AARCH64 {
            knix_arm64::decode(frame[..]);
        }
        if event == 5 { continue; }
        if event == knix_abi::ERR_TIMEDOUT {
            report("guest timed out");
            knix_execution::finish_process(process, 124);
        } else if event < 0 {
            report_backend("cannot resume guest process", event);
            knix_execution::finish_process(process, 125);
        } else if event == 2 {
            if frame[1] != 0 {
                knix_linux_shared::cleanup_process_robust(shared_maps, pool, proc_idx);
                knix_linux_shared::on_process_clear(shared_maps, pool, proc_idx, true);
                if proc_idx == 0 {
                    knix_execution::finish_process(process, frame[0] as i64);
                } else {
                    let sig_val = if frame[0] > 128 { (frame[0] - 128) as u32 } else { 9 };
                    let ex_vpid = registry.entries[proc_idx].pid;
                    let ex_sid = registry.entries[proc_idx].sid;
                    cancel_process_waits(pool.entries[proc_idx], table, ro_mounts, sockets, pipe_rt, sock_rt, groups, group_storage, false);
                    pool.entries[proc_idx].bindings = knix_resources::bindings(table);
                    knix_linux_procs::finish_child_process(registry, pool, proc_idx,
                                                           knix_execution::ProcessExit { value: sig_val, signaled: true },
                                                           table, ro_mounts, sockets, pipe_rt, timer_rt);
                    knix_linux_terminals::on_process_exit(terminals, table, registry, pool, pipe_rt, timer_rt, ex_vpid, ex_sid, -1, host_tty_idx);
                    active_proc = -1;
                }
            } else {
                knix_linux_procs::snapshot_thread_cpu(pool.entries[proc_idx], target);
                knix_linux_timers::clear_thread(timer_rt, proc_idx, slot, thread.id as i32);
                knix_linux_shared::cleanup_thread_robust(shared_maps, pool, proc_idx, thread);
                if target != host_group { knix_linux_trace::drain(target); }
                cancel_thread_waits(pool.entries[proc_idx], slot, table, ro_mounts, sockets, pipe_rt, sock_rt);
                knix_credential_store::release_groups(groups, group_storage, pool.entries[proc_idx].identities[slot].supplementary);
                if thread.id != self_vpid { knix_resources::set_pidfd_state(table, thread.id, .Reaped); }
                knix_execution::remove_thread(pool.entries[proc_idx].threads, slot, frame[0] as i64);
                if pool.entries[proc_idx].threads.active == 0 {
                    knix_linux_shared::on_process_clear(shared_maps, pool, proc_idx, true);
                }
                if proc_idx != 0 && pool.entries[proc_idx].threads.active == 0 {
                    let ex_vpid = registry.entries[proc_idx].pid;
                    let ex_sid = registry.entries[proc_idx].sid;
                    pool.entries[proc_idx].bindings = knix_resources::bindings(table);
                    knix_linux_procs::finish_child_process(registry, pool, proc_idx,
                                                           knix_execution::ProcessExit { value: (frame[0] & 255) as u32, signaled: false },
                                                           table, ro_mounts, sockets, pipe_rt, timer_rt);
                    knix_linux_terminals::on_process_exit(terminals, table, registry, pool, pipe_rt, timer_rt, ex_vpid, ex_sid, -1, host_tty_idx);
                    active_proc = -1;
                }
            }
        } else if event == 3 {
            knix_linux_shared::cleanup_process_robust(shared_maps, pool, proc_idx);
            knix_linux_shared::on_process_clear(shared_maps, pool, proc_idx, true);
            if proc_idx == 0 {
                knix_execution::finish_process(process, frame[0] as i64);
            } else {
                let sig_val = if frame[0] > 128 { (frame[0] - 128) as u32 } else { 9 };
                let ex_vpid = registry.entries[proc_idx].pid;
                let ex_sid = registry.entries[proc_idx].sid;
                cancel_process_waits(pool.entries[proc_idx], table, ro_mounts, sockets, pipe_rt, sock_rt, groups, group_storage, false);
                pool.entries[proc_idx].bindings = knix_resources::bindings(table);
                knix_linux_procs::finish_child_process(registry, pool, proc_idx,
                                                       knix_execution::ProcessExit { value: sig_val, signaled: true },
                                                       table, ro_mounts, sockets, pipe_rt, timer_rt);
                knix_linux_terminals::on_process_exit(terminals, table, registry, pool, pipe_rt, timer_rt, ex_vpid, ex_sid, -1, host_tty_idx);
                active_proc = -1;
            }
        } else if event == 4 {
            knix_linux_timers::on_signal_stop(target, timer_rt, proc_idx, slot, frame[0] as i32);
            pool.entries[proc_idx].threads.entries[slot].delivery = frame[0] as i32;
        } else if frame[0] == knix_abi::SYS_EXIT_GROUP {
            let code = knix_abi::exit_status(frame[1]);
            knix_linux_shared::cleanup_process_robust(shared_maps, pool, proc_idx);
            knix_linux_shared::on_process_clear(shared_maps, pool, proc_idx, true);
            if proc_idx == 0 {
                knix_execution::finish_process(process, code);
            } else {
                let ex_vpid = registry.entries[proc_idx].pid;
                let ex_sid = registry.entries[proc_idx].sid;
                cancel_process_waits(pool.entries[proc_idx], table, ro_mounts, sockets, pipe_rt, sock_rt, groups, group_storage, false);
                pool.entries[proc_idx].bindings = knix_resources::bindings(table);
                knix_linux_procs::finish_child_process(registry, pool, proc_idx,
                                                       knix_execution::ProcessExit { value: (code & 255) as u32, signaled: false },
                                                       table, ro_mounts, sockets, pipe_rt, timer_rt);
                knix_linux_terminals::on_process_exit(terminals, table, registry, pool, pipe_rt, timer_rt, ex_vpid, ex_sid, -1, host_tty_idx);
                active_proc = -1;
            }
        } else if frame[0] == knix_abi::SYS_EXIT {
            let code = knix_abi::exit_status(frame[1]);
            knix_linux_procs::snapshot_thread_cpu(pool.entries[proc_idx], target);
            knix_linux_timers::clear_thread(timer_rt, proc_idx, slot, thread.id as i32);
            knix_linux_shared::cleanup_thread_robust(shared_maps, pool, proc_idx, thread);
            if pool.entries[proc_idx].threads.active > 1 {
                let status = knix_linux_calls::exit_thread(target, machine, code as i32, deadline);
                if status < 0 {
                    report_backend("cannot finish guest thread", status);
                    knix_execution::finish_process(process, 125);
                    break;
                }
                if target != host_group { knix_linux_trace::drain(target); }
            } else if target != host_group {
                knix_linux_trace::stop_task(target);
            }
            cancel_thread_waits(pool.entries[proc_idx], slot, table, ro_mounts, sockets, pipe_rt, sock_rt);
            knix_credential_store::release_groups(groups, group_storage, pool.entries[proc_idx].identities[slot].supplementary);
            if thread.id != self_vpid { knix_resources::set_pidfd_state(table, thread.id, .Reaped); }
            knix_execution::remove_thread(pool.entries[proc_idx].threads, slot, code);
            if pool.entries[proc_idx].threads.active == 0 {
                knix_linux_shared::on_process_clear(shared_maps, pool, proc_idx, true);
            }
            if proc_idx != 0 && pool.entries[proc_idx].threads.active == 0 {
                let ex_vpid = registry.entries[proc_idx].pid;
                let ex_sid = registry.entries[proc_idx].sid;
                pool.entries[proc_idx].bindings = knix_resources::bindings(table);
                knix_linux_procs::finish_child_process(registry, pool, proc_idx,
                                                       knix_execution::ProcessExit { value: (code & 255) as u32, signaled: false },
                                                       table, ro_mounts, sockets, pipe_rt, timer_rt);
                knix_linux_terminals::on_process_exit(terminals, table, registry, pool, pipe_rt, timer_rt, ex_vpid, ex_sid, -1, host_tty_idx);
                active_proc = -1;
            }
        } else {
            var result = 0;
            var backend_status: i32 = 0;
            var parked = false;
            var exec_replaced = false;
            var pclone = knix_linux_procs::ProcessClone {};
            let pclone_rc, is_pclone = knix_linux_procs::is_process_clone(target, pool.entries[proc_idx].memory, frame[..], pclone);
            let listener = if multi_proc || pool.entries[proc_idx].threads.active > 1 {
                knix_linux_net::pending_accept(table,net_rt,frame[..])
            } else { -1 };
            if listener >= 0 {
                pool.entries[proc_idx].accept_wait[slot] = listener;
                pool.entries[proc_idx].reply_restart[slot] = frame[0];
                parked = true;
            } else if is_pclone {
                if pclone_rc < 0 {
                    result = pclone_rc;
                } else {
                    result = do_fork(pool, registry, table, fs, pipe_rt, timer_rt, shared_maps, groups, proc_idx, slot, target, pclone,
                                     deadline, machine, parked, backend_status);
                }
            } else if frame[0] == knix_abi::SYS_EXECVE || frame[0] == knix_abi::SYS_EXECVEAT {
                if shared_maps.file_region_count > 0 {
                    knix_linux_shared::sync_process_file_maps(shared_maps, pool, proc_idx);
                }
                let is_at = frame[0] == knix_abi::SYS_EXECVEAT;
                result = do_execve(pool, registry, files, ro_mounts, table, fs, sockets, pipe_rt, sock_rt,
                                   groups, group_storage, proc_idx, slot, target,
                                   if is_at { frame[2] } else { frame[1] },
                                   if is_at { frame[3] } else { frame[2] },
                                   if is_at { frame[4] } else { frame[3] },
                                   arena_bytes, deadline, machine, fork, exec_replaced,
                                   is_at, if is_at { frame[1] } else { 0 }, if is_at { frame[5] & 0xffffffff } else { 0 });
                if exec_replaced {
                    knix_linux_shared::on_process_clear(shared_maps, pool, proc_idx, false);
                    knix_linux_timers::on_exec(timer_rt, proc_idx);
                    knix_linux_terminals::reap_terminals(terminals, table, registry, pool, pipe_rt, timer_rt, proc_idx, host_tty_idx);
                    if proc_idx == 0 {
                        fast_ids_dirty = true;
                        fast_spans_dirty = true;
                        fast_files_dirty = true;
                    }
                }
            } else if frame[0] == knix_abi::SYS_WAIT4 || frame[0] == knix_abi::SYS_WAITID {
                let response, waits = knix_linux_procs::submit_wait(target, pool.entries[proc_idx].memory, registry,
                                                                    pool, table, proc_idx, slot, frame[0], frame[..]);
                result = response;
                parked = waits;
            } else if frame[0] == knix_abi::SYS_KILL {
                result = knix_linux_procs::handle_kill(registry, pool, table, pipe_rt, timer_rt, proc_idx,
                                                       pool.entries[proc_idx].identities[slot].user.real, frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_TKILL || frame[0] == knix_abi::SYS_TGKILL {
                result = knix_linux_procs::handle_tkill(registry, pool, table, pipe_rt, timer_rt, proc_idx,
                                                        pool.entries[proc_idx].identities[slot].user.real, frame[0], frame[..]);
            } else if frame[0] == knix_abi::SYS_RT_SIGQUEUEINFO || frame[0] == knix_abi::SYS_RT_TGSIGQUEUEINFO {
                result = knix_linux_procs::handle_sigqueueinfo(target, pool.entries[proc_idx].memory, registry, pool,
                                                               table, pipe_rt, timer_rt, proc_idx,
                                                               frame[0] == knix_abi::SYS_RT_TGSIGQUEUEINFO, frame[..]);
            } else if frame[0] == knix_abi::SYS_RT_SIGTIMEDWAIT {
                let response, waits = knix_linux_timers::start_sigtimedwait(target, timer_rt, proc_idx, slot, thread.id as i32,
                                                                            pool.entries[proc_idx].memory, pool.entries[proc_idx].actions,
                                                                            frame[1], frame[2], frame[3], frame[4]);
                result = response;
                parked = waits;
            } else if frame[0] == knix_abi::SYS_RT_SIGSUSPEND {
                let response, waits = knix_linux_timers::start_sigsuspend(target, timer_rt, proc_idx, slot,
                                                                          pool.entries[proc_idx].memory, frame[1], frame[2]);
                result = response;
                parked = waits;
            } else if frame[0] == knix_abi::SYS_PAUSE {
                let response, waits = knix_linux_timers::start_pause(target, timer_rt, proc_idx, slot);
                result = response;
                parked = waits;
            } else if knix_linux_timers::accepts_timer(frame[0]) {
                result = knix_linux_timers::dispatch_timer(target, timer_rt, proc_idx, pool.entries[proc_idx].threads,
                                                           pool.entries[proc_idx].memory, frame[0], frame[1], frame[2], frame[3], frame[4]);
            } else if frame[0] == knix_abi::SYS_PIDFD_OPEN {
                result = knix_linux_procs::pidfd_open(registry, pool, table, frame[1], frame[2]);
                if proc_idx == 0 { fast_files_dirty = true; }
            } else if frame[0] == knix_abi::SYS_PIDFD_GETFD {
                result = knix_linux_procs::pidfd_getfd(registry, pool, table, proc_idx, frame[1], frame[2], frame[3]);
                if proc_idx == 0 { fast_files_dirty = true; }
            } else if frame[0] == knix_abi::SYS_PIDFD_SEND_SIGNAL {
                result = knix_linux_procs::pidfd_send_signal(target, pool.entries[proc_idx].memory, registry, pool,
                                                             table, pipe_rt, timer_rt, proc_idx, slot, frame[1], frame[2], frame[3], frame[4]);
            } else if frame[0] == knix_abi::SYS_SIGNALFD || frame[0] == knix_abi::SYS_SIGNALFD4 {
                let sfd_flags = if frame[0] == knix_abi::SYS_SIGNALFD4 { frame[4] & 0xffffffff } else { 0 };
                result = knix_linux_pipes::signalfd_configure(target, proc_idx, pool.entries[proc_idx].memory, table,
                                                              pipe_rt, frame[1], frame[2], frame[3], sfd_flags);
                if proc_idx == 0 { fast_files_dirty = true; }
            } else if frame[0] == knix_abi::SYS_RT_SIGRETURN {
                backend_status = knix_signals::sigreturn(target, deadline, machine);
                if backend_status == 0 { knix_linux_timers::on_sigreturn(target, timer_rt, proc_idx, slot); }
            } else if knix_signals::is_signal_call(frame[0]) {
                let response, status = knix_signals::dispatch(host_group, target, pool.entries[proc_idx].threads,
                                                              pool.entries[proc_idx].actions, pool.entries[proc_idx].memory,
                                                              frame[..], deadline, machine, self_vpid);
                result = response;
                backend_status = status;
                if status == 0 && response == 0 {
                    if frame[0] == knix_abi::SYS_RT_SIGACTION && frame[2] != 0 {
                        let snum = (frame[1] & 0xffffffff) as i64;
                        if snum >= 1 && snum <= 64 && knix_execution::discard_signal(pool.entries[proc_idx].actions, snum) {
                            knix_linux_timers::clear_signal(timer_rt, proc_idx, snum as i32);
                        }
                    } else if frame[0] == knix_abi::SYS_RT_SIGPROCMASK && pipe_rt.sigfds[proc_idx].pending.len > 0 {
                        knix_linux_pipes::flush_unblocked_sigfd(target, host_group, pool.entries[proc_idx].actions, pipe_rt, proc_idx);
                    } else if frame[0] == knix_abi::SYS_RT_SIGPENDING {
                        var raw_p: u8[8] = [0; 8];
                        var cur_mask: u64 = 0;
                        knix_ptrace::get_mask(target, cur_mask);
                        let extra = knix_linux_pipes::sigfd_pending_mask(pipe_rt, proc_idx) |
                                    (knix_linux_timers::pending_mask_for(timer_rt, proc_idx, thread.id as i32) & cur_mask);
                        if extra != 0 && knix_memory::read(target, frame[1], raw_p[..]) == 8 {
                            let merged = knix_elf::le64(raw_p[..], 0) | extra;
                            knix_stat::put_field(raw_p[..], 0, merged, 8);
                            knix_memory::write(target, frame[1], raw_p[..]);
                        }
                    }
                }
            } else if frame[0] == knix_abi::SYS_CLONE || frame[0] == knix_abi::SYS_CLONE3 {
                if frame[0] == knix_abi::SYS_CLONE3 && frame[1] == 0 && frame[2] == 0 {
                    result = knix_abi::ERR_NOSYS;
                } else {
                let request, validation = knix_threads::decode_clone(target, pool.entries[proc_idx].memory, frame[..]);
                let want_tpidfd = validation == 0 && (request.flags & knix_threads::CLONE_PIDFD) != 0;
                if validation < 0 {
                    result = validation;
                } else if want_tpidfd && knix_resources::next_fd(table) < 0 {
                    result = knix_abi::ERR_MFILE;
                } else if !knix_execution::scheduling_can_clone(thread.scheduling) {
                    result = knix_abi::ERR_AGAIN;
                } else {
                    let response, status = knix_threads::clone(pool.entries[proc_idx].threads, slot, request, deadline, machine);
                    result = response;
                    backend_status = status;
                    if status == 0 && response > 0 {
                        let child = knix_execution::thread_slot(pool.entries[proc_idx].threads, response as u64);
                        pool.entries[proc_idx].identities[child] = pool.entries[proc_idx].identities[slot];
                        knix_credential_store::retain_groups(groups, pool.entries[proc_idx].identities[child].supplementary);
                        if want_tpidfd {
                            let t_pfd = knix_linux_procs::open_pidfd(table, response as i32, knix_process_abi::PIDFD_THREAD);
                            if t_pfd >= 0 { knix_futex::write_word(target, request.pidfd, t_pfd as u32); }
                        }
                    }
                }
                }
            } else if frame[0] == knix_abi::SYS_ARCH_PRCTL {
                result = arch_prctl(target, pool.entries[proc_idx].memory, frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_GETPID {
                result = self_vpid as i64;
            } else if frame[0] == knix_abi::SYS_GETPPID {
                result = registry.entries[proc_idx].parent as i64;
            } else if frame[0] == knix_abi::SYS_GETPGRP {
                result = registry.entries[proc_idx].pgid as i64;
            } else if frame[0] == knix_abi::SYS_GETPGID {
                let qpid = (frame[1] & 0xffffffff) as! i32;
                let t_idx = if qpid == 0 { proc_idx } else { knix_execution::process_slot(registry, qpid) };
                result = if t_idx >= 0 && !registry.entries[t_idx].exited { registry.entries[t_idx].pgid as i64 } else { knix_abi::ERR_SRCH };
            } else if frame[0] == knix_abi::SYS_SETPGID {
                let perr = knix_execution::set_process_group(registry, proc_idx, (frame[1] & 0xffffffff) as! i32,
                                                             (frame[2] & 0xffffffff) as! i32);
                result = knix_linux_procs::process_error_code(perr);
            } else if frame[0] == knix_abi::SYS_GETSID {
                let qpid = (frame[1] & 0xffffffff) as! i32;
                let t_idx = if qpid == 0 { proc_idx } else { knix_execution::process_slot(registry, qpid) };
                result = if t_idx >= 0 && !registry.entries[t_idx].exited { registry.entries[t_idx].sid as i64 } else { knix_abi::ERR_SRCH };
            } else if frame[0] == knix_abi::SYS_SETSID {
                let perr = knix_execution::start_session(registry, proc_idx);
                result = if perr == .None { registry.entries[proc_idx].sid as i64 } else { knix_linux_procs::process_error_code(perr) };
            } else if frame[0] == knix_abi::SYS_UNAME {
                result = write_uname(target, pool.entries[proc_idx].memory, frame[1], machine, net_cfg.pod.hostname[..]);
            } else if frame[0] == knix_abi::SYS_GETTIMEOFDAY {
                result = write_gettimeofday(target, pool.entries[proc_idx].memory, frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_GETRUSAGE {
                result = write_rusage(target, pool.entries[proc_idx], frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_TIMES {
                result = write_times(target, pool.entries[proc_idx], frame[1]);
            } else if frame[0] == knix_abi::SYS_SYSINFO {
                result = write_sysinfo(target, pool.entries[proc_idx].memory, frame[1],
                                       pool.entries[proc_idx].memory.arena_limit, pool.entries[proc_idx].threads.active);
            } else if frame[0] == knix_abi::SYS_PRCTL {
                result = handle_prctl(target, pool.entries[proc_idx].memory, registry, proc_idx, fs, frame[1], frame[2]);
            } else if knix_identity_calls::accepts(frame[0]) {
                let write = fn[target: i32](address: u64, data: const u8[:]) -> i64 {
                    return knix_memory::write(target, address, data);
                };
                let supplemental = knix_credential_store::group_members(groups, pool.entries[proc_idx].identities[slot].supplementary);
                result = knix_identity_calls::query(pool.entries[proc_idx].identities[slot], supplemental,
                                                    pool.entries[proc_idx].memory, frame[0], frame[1], frame[2], frame[3], write);
            } else if knix_identity_calls::changes(frame[0]) {
                let current: knix_policy::Credentials& = pool.entries[proc_idx].identities[slot];
                if frame[0] == knix_abi::SYS_SETGROUPS {
                    let read = fn[target: i32](address: u64, data: u8[:]) -> i64 { return knix_memory::read(target, address, data); };
                    result = knix_identity_calls::set_groups(current, groups, group_storage, pool.entries[proc_idx].memory,
                                                             frame[1], frame[2], read,
                                                             fn(_members: const u32[:]) -> i64 { return 0; });
                } else {
                    let request = knix_identity_calls::decode_change(frame[0], frame[1], frame[2], frame[3]);
                    result = knix_identity_calls::set_ids(current, request, fn(_change: knix_policy::CredentialChange) -> i64 { return 0; });
                }
                if proc_idx == 0 { fast_ids_dirty = true; }
            } else if frame[0] == knix_abi::SYS_SCHED_YIELD {
                if deadline_task { knix_execution::yield_deadline(knix_execution::deadline_job(pool.entries[proc_idx].threads.entries[slot])); }
                if pool.entries[proc_idx].threads.entries[slot].run_position.ticket != 0 {
                    knix_execution::append_runnable(realtime_queue, pool.entries[proc_idx].threads.entries[slot].run_position);
                }
                if schedulable && competing { knix_execution::yield_fair(pool.entries[proc_idx].threads.entries[slot].fair_position); }
                result = 0;
            } else if knix_limit_calls::accepts(frame[0]) {
                let tid = frame[1] & 0xffffffff;
                var target_p: i64 = proc_idx;
                var exists = true;
                if frame[0] == knix_abi::SYS_PRLIMIT64 && tid != 0 && tid != (self_vpid as u64) {
                    if knix_execution::thread_slot(pool.entries[proc_idx].threads, tid) < 0 {
                        let other = knix_execution::process_slot(registry, tid as! i32);
                        if other >= 0 && pool.entries[other].alive { target_p = other; }
                        else { exists = false; }
                    }
                }
                let call = knix_limit_calls::request(frame[0], frame[1], frame[2], frame[3], frame[4]);
                let read = fn[target: i32](address: u64, data: u8[:]) -> i64 { return knix_memory::read(target, address, data); };
                let write = fn[target: i32](address: u64, data: const u8[:]) -> i64 { return knix_memory::write(target, address, data); };
                result = knix_limit_calls::dispatch(pool.entries[proc_idx].memory, pool.entries[target_p].limits,
                                                    exists, call, false, read, write);
                if target_p == proc_idx {
                    fs.fsize_limit = pool.entries[proc_idx].limits.file_size.soft;
                    let soft_fds = pool.entries[proc_idx].limits.open_files.soft;
                    table.allocation_limit = if soft_fds < (max_fds as u64) { soft_fds as i64 } else { max_fds };
                }
            } else if knix_scheduling::priority_call(frame[0]) {
                let setting = frame[0] == knix_abi::SYS_SETPRIORITY;
                let caller_uid = pool.entries[proc_idx].identities[slot].user.effective;
                let scope, ptarget = knix_scheduling::priority_target(frame[1], frame[2], thread.id,
                                                                      registry.entries[proc_idx].pgid, caller_uid);
                var access = knix_scheduling::NiceAccess {};
                for p_i in pool.entries.len {
                    if !pool.entries[p_i].alive { continue; }
                    let p_uid = pool.entries[p_i].identities[0].user.real;
                    if knix_scheduling::matches_priority_group(scope, ptarget, registry.entries[p_i].pgid, p_uid) {
                        knix_scheduling::access_nice(pool.entries[p_i].threads, scope, ptarget, setting, frame[3],
                                                     caller_uid == 0, pool.entries[p_i].limits.nice.soft, access);
                    }
                }
                result = knix_scheduling::nice_result(scope, setting, access);
                fair_enabled = fair_enabled || access.changed;
            } else if knix_scheduling::accepts(frame[0]) {
                let tid = frame[1] & 0xffffffff;
                let selected = if tid == 0 || !knix_scheduling::takes_tid(frame[0]) { slot }
                               else { knix_execution::thread_slot(pool.entries[proc_idx].threads, tid) };
                let read = fn[target: i32](address: u64, data: u8[:]) -> i64 { return knix_memory::read(target, address, data); };
                let write = fn[target: i32](address: u64, data: const u8[:]) -> i64 { return knix_memory::write(target, address, data); };
                let reserved_bandwidth = if deadline_enabled && frame[0] == knix_abi::SYS_SCHED_SETATTR {
                    knix_execution::reserved_deadline_bandwidth(pool.entries[proc_idx].threads, selected)
                } else { 0 };
                let access = knix_scheduling::SchedulerAccess { false, scheduling.deadline, reserved_bandwidth, clock_ns() };
                result = knix_scheduling::dispatch(pool.entries[proc_idx].threads, selected, pool.entries[proc_idx].memory,
                                                   frame[0], frame[1], frame[2], frame[3], frame[4],
                                                   access, pool.entries[proc_idx].limits, read, write);
                if result == 0 && selected >= 0 {
                    let parameters = pool.entries[proc_idx].threads.entries[selected].scheduling;
                    realtime_enabled = realtime_enabled || parameters.priority > 0;
                    deadline_enabled = deadline_enabled || parameters.policy == .Deadline;
                    fair_enabled = fair_enabled || knix_execution::weighted_scheduling(parameters);
                }
            } else if frame[0] == knix_abi::SYS_GETTID {
                result = thread.id;
            } else if frame[0] == knix_abi::SYS_SET_TID_ADDRESS {
                pool.entries[proc_idx].threads.entries[slot].clear_tid = frame[1];
                result = thread.id;
            } else if frame[0] == knix_abi::SYS_SET_ROBUST_LIST {
                result = knix_robust::set_list(pool.entries[proc_idx].threads.entries[slot], frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_GET_ROBUST_LIST {
                result = knix_robust::get_list(pool.entries[proc_idx].threads, slot, pool.entries[proc_idx].memory,
                                               frame[1], frame[2], frame[3]);
            } else if knix_futex::is_futex_call(frame[0]) {
                let response, waits = knix_linux_shared::dispatch_futex(shared_maps, pool, proc_idx, slot, futex_vectors,
                                                                        frame[..], deadline);
                result = response;
                parked = waits;
            } else if frame[0] == knix_abi::SYS_CLOCK_GETTIME {
                result = knix_futex::clock_gettime(target, pool.entries[proc_idx].memory, frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_CLOCK_GETRES {
                result = knix_futex::clock_getres(target, pool.entries[proc_idx].memory, frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_GETRANDOM {
                let write = fn[target: i32, deadline: i64](address: u64, data: const u8[:]) -> i64 {
                    if knix_platform::knix_monotonic_ms() >= deadline { return knix_abi::ERR_TIMEDOUT; }
                    return knix_memory::write(target, address, data);
                };
                result = knix_random_calls::getrandom(pool.entries[proc_idx].memory, frame[1], frame[2], frame[3], write);
            } else if frame[0] == knix_abi::SYS_MMAP || frame[0] == knix_abi::SYS_MPROTECT ||
                      frame[0] == knix_abi::SYS_MUNMAP {
                let as_soft = pool.entries[proc_idx].limits.address_space.soft;
                let over_as = frame[0] == knix_abi::SYS_MMAP && frame[2] > 0 &&
                    (frame[2] > as_soft || knix_execution::total_mapped_bytes(pool.entries[proc_idx].memory) > as_soft - frame[2]);
                let pre_err = if over_as { knix_abi::ERR_NOMEM } else { knix_linux_shared::pre_page_call(shared_maps, pool, proc_idx, frame[..]) };
                if pre_err < 0 {
                    result = pre_err;
                } else {
                    let was_unreadable = frame[0] == knix_abi::SYS_MPROTECT &&
                        knix_execution::arena_access(pool.entries[proc_idx].memory.arena, frame[1], knix_execution::CAN_READ) == 0;
                    var page_change = knix_pages::PageChange {};
                    let response, status = knix_pages::apply(target, pool.entries[proc_idx].memory, table, ro_mounts,
                                                             frame[..], deadline, machine, page_change,
                                                             ro_map_cache, host_group);
                    result = response;
                    backend_status = status;
                    if status == 0 && response >= 0 {
                        knix_linux_shared::on_page_change(shared_maps, pool, proc_idx, ro_mounts, page_change, was_unreadable);
                    }
                    if proc_idx == 0 { fast_spans_dirty = true; }
                }
            } else if frame[0] == knix_abi::SYS_BRK {
                let response, status = knix_pages::apply_brk(target, pool.entries[proc_idx].memory, frame[1],
                                                             pool.entries[proc_idx].limits.data.soft,
                                                             pool.entries[proc_idx].limits.address_space.soft,
                                                             deadline, machine);
                result = response;
                backend_status = status;
                if proc_idx == 0 { fast_spans_dirty = true; }
            } else if frame[0] == knix_abi::SYS_MREMAP {
                let is_sh = knix_linux_shared::has_shared_overlap(shared_maps, proc_idx, frame[1], frame[1] + frame[2]);
                let response, status = knix_pages::apply_mremap(target, pool.entries[proc_idx].memory, frame[..],
                                                                pool.entries[proc_idx].limits.address_space.soft,
                                                                deadline, machine, is_sh);
                knix_pages::ro_cache_clear_group(ro_map_cache, host_group);
                result = response;
                backend_status = status;
                if proc_idx == 0 { fast_spans_dirty = true; }
            } else if frame[0] == knix_abi::SYS_MADVISE {
                let is_sh_fn = fn[shared_maps: const knix_linux_shared::SharedMapTable&, proc_idx: i64](page_addr: u64) -> bool {
                    return knix_linux_shared::has_shared_overlap(shared_maps, proc_idx, page_addr, page_addr + knix_execution::PAGE_SIZE);
                };
                result = knix_pages::apply_madvise(target, pool.entries[proc_idx].memory, frame[1], frame[2], frame[3] & 0xffffffff, is_sh_fn);
                knix_pages::ro_cache_clear_group(ro_map_cache, host_group);
            } else if frame[0] == knix_abi::SYS_MSYNC {
                result = knix_linux_shared::handle_msync(shared_maps, pool, proc_idx, frame[1], frame[2], frame[3] & 0xffffffff);
            } else if frame[0] == knix_abi::SYS_SYNC {
                if shared_maps.file_region_count > 0 { knix_linux_shared::sync_process_file_maps(shared_maps, pool, proc_idx); }
                result = 0;
            } else if frame[0] == knix_abi::SYS_SPLICE {
                fs.self_pid = self_vpid;
                result = knix_io::handle_splice(target, pool.entries[proc_idx].memory, files, ro_mounts, table, fs, pipes, frame[..], buffer[..]);
                if result == knix_abi::ERR_PIPE {
                    knix_linux_procs::deliver_signal_to_proc(registry, pool, table, pipe_rt, timer_rt, proc_idx, slot, proc_idx,
                                                             knix_execution::PendingSignal { number: 13, code: 0 });
                }
                if fs.sigxfsz_hit {
                    fs.sigxfsz_hit = false;
                    knix_linux_procs::deliver_signal_to_proc(registry, pool, table, pipe_rt, timer_rt, proc_idx, slot, proc_idx,
                                                             knix_execution::PendingSignal { number: 25, code: 128 });
                }
            } else if knix_linux_xattrs::accepts(frame[0]) {
                result = knix_linux_xattrs::dispatch(target, pool.entries[proc_idx].memory, files, ro_mounts, table, fs,
                                                     terminals, pool.entries[proc_idx].identities[slot], xattr_store, frame[..]);
            } else if frame[0] == knix_abi::SYS_PIPE || frame[0] == knix_abi::SYS_PIPE2 {
                let flags = if frame[0] == knix_abi::SYS_PIPE2 { frame[2] & 0xffffffff } else { 0 };
                result = knix_linux_pipes::create_pipe(target, pool.entries[proc_idx].memory, table, pipes, frame[1], flags);
                if proc_idx == 0 { fast_files_dirty = true; }
            } else if frame[0] == knix_abi::SYS_EPOLL_CREATE || frame[0] == knix_abi::SYS_EPOLL_CREATE1 {
                result = knix_linux_pipes::epoll_create(table, frame[0], frame[1]);
                if proc_idx == 0 { fast_files_dirty = true; }
            } else if frame[0] == knix_abi::SYS_EPOLL_CTL {
                knix_linux_net::sample_events(net_rt,pipe_rt.net_events[..]);
                result = knix_linux_pipes::epoll_ctl(target, proc_idx, pool.entries[proc_idx].memory, table, pipes, terminals, sockets, pipe_rt,
                                                     frame[1], frame[2] & 0xffffffff, frame[3], frame[4], machine);
            } else if frame[0] == knix_abi::SYS_EVENTFD || frame[0] == knix_abi::SYS_EVENTFD2 {
                result = knix_linux_pipes::eventfd_create(table, frame[0], frame[1], frame[2]);
                if proc_idx == 0 { fast_files_dirty = true; }
            } else if frame[0] == knix_abi::SYS_TIMERFD_CREATE {
                result = knix_linux_pipes::timerfd_create(table, pipe_rt, frame[1], frame[2]);
                if proc_idx == 0 { fast_files_dirty = true; }
            } else if frame[0] == knix_abi::SYS_TIMERFD_SETTIME {
                result = knix_linux_pipes::timerfd_settime(target, pool.entries[proc_idx].memory, table, pipe_rt,
                                                           frame[1], frame[2] & 0xffffffff, frame[3], frame[4], now);
            } else if frame[0] == knix_abi::SYS_TIMERFD_GETTIME {
                result = knix_linux_pipes::timerfd_gettime(target, pool.entries[proc_idx].memory, table, pipe_rt,
                                                           frame[1], frame[2], now);
            } else if knix_linux_pipes::is_readiness_call(frame[0]) {
                knix_linux_net::sample_events(net_rt,pipe_rt.net_events[..]);
                let response, wslot = knix_linux_pipes::submit_readiness(target, proc_idx, slot, pool.entries[proc_idx].memory,
                                                                         table, pipes, terminals, sockets, pipe_rt,
                                                                         frame[0], frame[..], now, machine);
                result = response;
                if wslot >= 0 { pool.entries[proc_idx].ready_wait[slot] = wslot; parked = true; }
            } else if knix_linux_sockets::is_socket_call(frame[0]) {
                let net_handled, net_res = knix_linux_net::try_dispatch(target, pool.entries[proc_idx].memory, table, fs, net_rt, frame[..]);
                if net_handled {
                    result = net_res;
                } else {
                    let response, wslot = knix_linux_sockets::dispatch(target, host_group, proc_idx, slot, pool.entries[proc_idx].memory,
                                                                       table, ro_mounts, fs, sockets, sock_rt,
                                                                       pool.entries[proc_idx].identities[slot], self_vpid, frame[..]);
                    result = response;
                    if wslot >= 0 { pool.entries[proc_idx].sock_wait[slot] = wslot; parked = true; }
                }
                if proc_idx == 0 { fast_files_dirty = true; }
            } else if frame[0] == knix_abi::SYS_IOCTL {
                let ioctl_req = frame[2] & 0xffffffff;
                let ioctl_fd = knix_resources::GuestFd { (frame[1] & 0xffffffff) as i64 };
                let ioctl_desc, ioctl_ok = knix_resources::describe(table, ioctl_fd);
                if ioctl_req == knix_io::FIOCLEX || ioctl_req == knix_io::FIONCLEX || ioctl_req == knix_io::FIONBIO {
                    result = knix_io::dispatch(target, pool.entries[proc_idx].memory, files, ro_mounts, table, fs,
                                               terminals, registry.entries[proc_idx], sockets,
                                               pool.entries[proc_idx].identities[slot],
                                               frame[..], buffer[..], output_left, deadline, machine);
                    if ioctl_req == knix_io::FIONBIO && result == 0 {
                        knix_linux_net::sync_nonblock(table, net_rt, frame[1]);
                    }
                } else if ioctl_ok && knix_resources::is_terminal(ioctl_desc.kind) {
                    let job = knix_linux_terminals::check_job_control(target, registry, pool, table, pipe_rt, timer_rt, terminals,
                                                                      proc_idx, ioctl_desc, frame[0], ioctl_req);
                    if job == knix_abi::RESTART_SYSCALL || job == knix_linux_terminals::RESTART_DIRECT {
                        pool.entries[proc_idx].threads.entries[slot].reply = job;
                        pool.entries[proc_idx].threads.entries[slot].reply_pending = true;
                        pool.entries[proc_idx].reply_restart[slot] = frame[0];
                        parked = true;
                    } else if job < 0 {
                        result = job;
                    } else {
                        let io_res, tty_ev = knix_linux_terminals::ioctl(target, pool.entries[proc_idx].memory, terminals,
                                                                         table, registry, proc_idx, ioctl_fd, ioctl_req, frame[3], machine);
                        result = io_res;
                        knix_linux_terminals::deliver_event(registry, pool, table, pipe_rt, timer_rt, proc_idx, tty_ev);
                        if proc_idx == 0 { fast_files_dirty = true; }
                    }
                } else if ioctl_ok && ioctl_desc.kind == .TimerFd && ioctl_req == knix_linux_pipes::TFD_IOC_SET_TICKS {
                    result = knix_linux_pipes::timerfd_set_ticks(target, pool.entries[proc_idx].memory, table, pipe_rt, frame[1], frame[3]);
                } else if ioctl_req == knix_linux_sockets::FIONREAD {
                    let fion_res, handled = knix_linux_sockets::fionread_ioctl(target, pool.entries[proc_idx].memory, table, sockets, frame[1], frame[3]);
                    if handled {
                        result = fion_res;
                    } else {
                        let nf_res, n_handled = knix_linux_net::fionread_ioctl(target, pool.entries[proc_idx].memory, table, net_rt, frame[1], frame[3]);
                        if n_handled {
                            result = nf_res;
                        } else {
                            result = knix_io::dispatch(target, pool.entries[proc_idx].memory, files, ro_mounts, table, fs,
                                                       terminals, registry.entries[proc_idx], sockets,
                                                       pool.entries[proc_idx].identities[slot],
                                                       frame[..], buffer[..], output_left, deadline, machine);
                        }
                    }
                } else {
                    result = knix_io::dispatch(target, pool.entries[proc_idx].memory, files, ro_mounts, table, fs,
                                               terminals, registry.entries[proc_idx], sockets,
                                               pool.entries[proc_idx].identities[slot],
                                               frame[..], buffer[..], output_left, deadline, machine);
                }
            } else {
                let pipe_desc = knix_linux_pipes::pipe_endpoint(table, frame[0], frame[1]);
                let net_desc = if pipe_desc < 0 { knix_linux_net::net_io_endpoint(table, frame[0], frame[1]) } else { -1 };
                let sock_desc = if pipe_desc < 0 && net_desc < 0 { knix_linux_sockets::socket_io_endpoint(table, frame[0], frame[1]) } else { -1 };
                if net_desc >= 0 {
                    result = knix_linux_net::handle_io(target, pool.entries[proc_idx].memory, table, net_rt, net_desc, frame[0], frame[2], frame[3]);
                } else if pipe_desc >= 0 {
                    let job = if table.descriptions[pipe_desc].kind == .TerminalSlave {
                        knix_linux_terminals::check_job_control(target, registry, pool, table, pipe_rt, timer_rt, terminals,
                                                                proc_idx, table.descriptions[pipe_desc], frame[0], 0)
                    } else { 0 };
                    if job == knix_abi::RESTART_SYSCALL || job == knix_linux_terminals::RESTART_DIRECT {
                        pool.entries[proc_idx].threads.entries[slot].reply = job;
                        pool.entries[proc_idx].threads.entries[slot].reply_pending = true;
                        pool.entries[proc_idx].reply_restart[slot] = frame[0];
                        parked = true;
                    } else if job < 0 {
                        result = job;
                    } else {
                        let response, wslot = knix_linux_pipes::submit_pipe(target, host_group, proc_idx, slot, pool.entries[proc_idx].memory,
                                                                            table, pipes, terminals, pipe_rt, pipe_desc, frame[0], frame[2], frame[3], now);
                        knix_linux_terminals::drain_pipe_notices(registry, pool, table, pipe_rt, timer_rt, proc_idx);
                        result = response;
                        if wslot >= 0 { pool.entries[proc_idx].pipe_wait[slot] = wslot; parked = true; }
                    }
                } else if sock_desc >= 0 {
                    let response, wslot = knix_linux_sockets::submit_io(target, host_group, proc_idx, slot, pool.entries[proc_idx].memory,
                                                                        table, ro_mounts, sockets, sock_rt,
                                                                        pool.entries[proc_idx].identities[slot], self_vpid,
                                                                        sock_desc, frame[0], frame[2], frame[3]);
                    result = response;
                    if wslot >= 0 { pool.entries[proc_idx].sock_wait[slot] = wslot; parked = true; }
                } else if frame[0] == knix_abi::SYS_FLOCK ||
                          (frame[0] == knix_abi::SYS_FCNTL && knix_file_locks::is_record_cmd(frame[2] & 0xffffffff)) {
                    fs.self_pid = self_vpid;
                    var lwait = knix_file_locks::LockWait {};
                    let lrc = knix_io::handle_file_lock(target, pool.entries[proc_idx].memory, files, ro_mounts, table, fs,
                                                        frame[0], frame[..], lwait);
                    if lrc == knix_file_locks::WAIT {
                        var active_waits: knix_file_locks::LockWait[>..] = [];
                        for p_w in pool.entries {
                            if !p_w.alive { continue; }
                            for tw in p_w.lock_wait {
                                if tw.active { active_waits.push(tw); }
                            }
                        }
                        if knix_file_locks::detect_deadlock(ro_mounts.locks, active_waits[..], lwait) {
                            result = knix_file_locks::ERR_DEADLK;
                        } else {
                            pool.entries[proc_idx].lock_wait[slot] = lwait;
                            parked = true;
                            result = 0;
                        }
                    } else {
                        result = lrc;
                    }
                } else {
                    let pre_io = knix_linux_shared::pre_io_sync(shared_maps, pool, table, ro_mounts, frame[..]);
                    if pre_io < 0 {
                        result = pre_io;
                    } else {
                        result = knix_io::dispatch(target, pool.entries[proc_idx].memory, files, ro_mounts, table, fs,
                                                   terminals, registry.entries[proc_idx], sockets,
                                                   pool.entries[proc_idx].identities[slot],
                                                   frame[..], buffer[..], output_left, deadline, machine);
                        if frame[0] == knix_abi::SYS_FCNTL && (frame[2] & 0xffffffff) == knix_io::F_SETFL && result == 0 {
                            knix_linux_net::sync_nonblock(table, net_rt, frame[1]);
                        }
                        knix_linux_shared::post_io_sync(shared_maps, pool, table, ro_mounts, frame[..], result);
                    }
                    if fs.sigxfsz_hit {
                        fs.sigxfsz_hit = false;
                        knix_linux_procs::deliver_signal_to_proc(registry, pool, table, pipe_rt, timer_rt, proc_idx, slot, proc_idx,
                                                                 knix_execution::PendingSignal { number: 25, code: 128 });
                    }
                    if frame[0] == knix_abi::SYS_CLOSE || frame[0] == knix_abi::SYS_CLOSE_RANGE ||
                       frame[0] == knix_abi::SYS_DUP2 || frame[0] == knix_abi::SYS_DUP3 {
                        knix_linux_terminals::reap_terminals(terminals, table, registry, pool, pipe_rt, timer_rt, proc_idx, host_tty_idx);
                        knix_linux_net::reap_unused(net_rt, table);
                    }
                    if proc_idx == 0 && frame[0] != knix_abi::SYS_WRITE && frame[0] != knix_abi::SYS_WRITEV &&
                       frame[0] != knix_abi::SYS_FSTAT && frame[0] != knix_abi::SYS_FSTATFS {
                        fast_files_dirty = true;
                    }
                }
            }
            if parked {
                knix_execution::remove_runnable(pool.entries[proc_idx].threads.entries[slot].run_position);
                if thread.scheduling.policy == .Deadline {
                    knix_execution::block_deadline(pool.entries[proc_idx].threads.entries[slot].deadline_position, thread.scheduling.deadline);
                }
            }
            if (result == knix_abi::ERR_TIMEDOUT && !knix_futex::is_futex_call(frame[0])) ||
               backend_status == knix_abi::ERR_TIMEDOUT {
                report("guest timed out");
                knix_execution::finish_process(process, 124);
            } else if backend_status < 0 {
                report_backend("guest operation lost synchronization", backend_status);
                knix_execution::finish_process(process, 125);
            } else if !parked && !exec_replaced && frame[0] != knix_abi::SYS_RT_SIGRETURN {
                let reply = knix_linux_calls::reply(target, machine, result);
                if reply < 0 {
                    report_backend("cannot reply to guest process", reply);
                    knix_execution::finish_process(process, 125);
                }
            }
        }
    }
    return process.status;
}

fn arch_prctl(pid: i32, memory: const knix_execution::GuestMemory&, operation: u64, address: u64) -> i64 {
    if operation != knix_abi::ARCH_SET_FS { return knix_abi::ERR_INVAL; }
    if address != 0 &&
       knix_execution::accessible(memory, knix_execution::GuestAddress { address }, knix_execution::CAN_WRITE) == 0 {
        return knix_abi::ERR_FAULT;
    }
    return knix_linux_syscall::set_fs(pid, address);
}

fn copy_uts_field(buf: u8[:], offset: i64, value: const u8[:]) {
    let n = min(value.len, 64);
    for i in n { buf[offset + i] = value[i]; }
}

fn write_uname(pid: i32, memory: const knix_execution::GuestMemory&, addr: u64, machine: u16, hostname: const u8[:]) -> i64 {
    if addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < 390 {
        return knix_abi::ERR_FAULT;
    }
    var buf: u8[390] = [0; 390];
    copy_uts_field(buf[..], 0, "Linux");
    copy_uts_field(buf[..], 65, hostname);
    copy_uts_field(buf[..], 130, "6.6.0");
    copy_uts_field(buf[..], 195, "#1 SMP");
    copy_uts_field(buf[..], 260, if machine == knix_elf::AARCH64 { "aarch64" } else { "x86_64" });
    copy_uts_field(buf[..], 325, "(none)");
    return if knix_memory::write(pid, addr, buf[..]) == 390 { 0 } else { knix_abi::ERR_FAULT };
}

fn write_gettimeofday(pid: i32, memory: const knix_execution::GuestMemory&, tv_addr: u64, tz_addr: u64) -> i64 {
    if tv_addr != 0 {
        if knix_execution::accessible(memory, knix_execution::GuestAddress { tv_addr }, knix_execution::CAN_WRITE) < 16 {
            return knix_abi::ERR_FAULT;
        }
        let ns = time_ns();
        let sec = ns / knix_linux_clock::NANOS_PER_SECOND;
        let usec = (ns % knix_linux_clock::NANOS_PER_SECOND) / 1000;
        var raw: u8[16] = [0; 16];
        knix_stat::put_field(raw[..], 0, sec as! u64, 8);
        knix_stat::put_field(raw[..], 8, usec as! u64, 8);
        if knix_memory::write(pid, tv_addr, raw[..]) != 16 { return knix_abi::ERR_FAULT; }
    }
    if tz_addr != 0 {
        if knix_execution::accessible(memory, knix_execution::GuestAddress { tz_addr }, knix_execution::CAN_WRITE) < 8 {
            return knix_abi::ERR_FAULT;
        }
        let zeros: u8[8] = [0; 8];
        if knix_memory::write(pid, tz_addr, zeros[..]) != 8 { return knix_abi::ERR_FAULT; }
    }
    return 0;
}

fn write_rusage(pid: i32, proc: const knix_linux_procs::LinuxProcess&, who_raw: u64, addr: u64) -> i64 {
    let who = (who_raw & 0xffffffff) as! i32;
    if who != knix_cpu_abi::RUSAGE_SELF && who != knix_cpu_abi::RUSAGE_CHILDREN && who != knix_cpu_abi::RUSAGE_THREAD {
        return knix_abi::ERR_INVAL;
    }
    if addr == 0 { return knix_abi::ERR_FAULT; }
    let cpu = if who == knix_cpu_abi::RUSAGE_CHILDREN { proc.children_cpu }
              else if who == knix_cpu_abi::RUSAGE_THREAD { knix_linux_procs::sample_thread_cpu(proc.host_pid, pid) }
              else { knix_linux_procs::sample_process_cpu(proc) };
    return knix_linux_procs::write_rusage_record(pid, proc.memory, addr, cpu);
}

fn write_times(pid: i32, proc: const knix_linux_procs::LinuxProcess&, addr: u64) -> i64 {
    if addr != 0 {
        if knix_execution::accessible(proc.memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < 32 {
            return knix_abi::ERR_FAULT;
        }
        let words = knix_cpu_abi::times(knix_linux_procs::sample_process_cpu(proc), proc.children_cpu);
        var raw: u8[32] = [0; 32];
        for i in 4 { knix_stat::put_field(raw[..], i * 8, words[i], 8); }
        if knix_memory::write(pid, addr, raw[..]) != 32 { return knix_abi::ERR_FAULT; }
    }
    let ns = clock_ns();
    return if ns > 0 { ((ns as u64) / knix_cpu_abi::NS_PER_TICK) as i64 } else { 0 };
}

fn write_sysinfo(pid: i32, memory: const knix_execution::GuestMemory&, addr: u64, arena_limit: u64, procs: i64) -> i64 {
    if addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < 112 {
        return knix_abi::ERR_FAULT;
    }
    var raw: u8[112] = [0; 112];
    knix_stat::put_field(raw[..], 0, 1, 8);
    knix_stat::put_field(raw[..], 32, arena_limit, 8);
    knix_stat::put_field(raw[..], 40, arena_limit / 2, 8);
    knix_stat::put_field(raw[..], 80, (if procs > 0 { procs } else { 1 }) as u64, 2);
    knix_stat::put_field(raw[..], 104, 1, 4);
    return if knix_memory::write(pid, addr, raw[..]) == 112 { 0 } else { knix_abi::ERR_FAULT };
}

fn handle_prctl(pid: i32, memory: const knix_execution::GuestMemory&, registry: knix_execution::ProcessRegistry&,
                proc_idx: i64, fs: knix_io::ProcessFs&, option: u64, arg2: u64) -> i64 {
    let opt = option & 0xffffffff;
    if opt == 15 {
        if arg2 == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { arg2 }, knix_execution::CAN_READ) == 0 {
            return knix_abi::ERR_FAULT;
        }
        var raw: u8[16] = [0; 16];
        let got = knix_memory::read(pid, arg2, raw[..]);
        if got <= 0 { return knix_abi::ERR_FAULT; }
        for i in 16 { fs.comm[i] = 0; }
        for i in min(got, 15) {
            if raw[i] == 0 { break; }
            fs.comm[i] = raw[i];
        }
        return 0;
    }
    if opt == 16 {
        if arg2 == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { arg2 }, knix_execution::CAN_WRITE) < 16 {
            return knix_abi::ERR_FAULT;
        }
        return if knix_memory::write(pid, arg2, fs.comm[..]) == 16 { 0 } else { knix_abi::ERR_FAULT };
    }
    if opt == 1 {
        let sig = arg2 & 0xffffffff;
        if sig > knix_execution::SIGNAL_COUNT { return knix_abi::ERR_INVAL; }
        registry.entries[proc_idx].pdeathsig = sig as i32;
        return 0;
    }
    if opt == 2 {
        if arg2 == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { arg2 }, knix_execution::CAN_WRITE) < 4 {
            return knix_abi::ERR_FAULT;
        }
        var raw_sig: u8[4] = [0; 4];
        knix_stat::put_field(raw_sig[..], 0, registry.entries[proc_idx].pdeathsig as! u64, 4);
        return if knix_memory::write(pid, arg2, raw_sig[..]) == 4 { 0 } else { knix_abi::ERR_FAULT };
    }
    if opt == 3 { return if registry.entries[proc_idx].dumpable { 1 } else { 0 }; }
    if opt == 4 {
        if arg2 > 1 { return knix_abi::ERR_INVAL; }
        knix_execution::set_dumpable(registry, proc_idx, arg2 == 1);
        return 0;
    }
    if opt == 23 { return 0; }
    if opt == 38 { return if arg2 == 1 { 0 } else { knix_abi::ERR_INVAL }; }
    if opt == 39 { return 1; }
    return knix_abi::ERR_INVAL;
}

struct LinuxPollFd {
    fd: i32 = 0,
    events: i16 = 0,
    revents: i16 = 0,
}

fn linux_read_exact(fd: i32, buf: u8[:]) -> bool {
    var off: i64 = 0;
    while off < buf.len {
        let addr = knix_linux_kernel::buffer_address(buf[off..]);
        let n = knix_linux_kernel::invoke(knix_linux_kernel::number(0, 63), fd as! u64, addr, (buf.len - off) as u64);
        if n <= 0 {
            if n == -4 { continue; }
            return false;
        }
        off += n;
    }
    return true;
}

fn linux_write_all(fd: i32, buf: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < buf.len {
        let addr = knix_linux_kernel::buffer_address(buf[off..]);
        let n = knix_linux_kernel::invoke(knix_linux_kernel::number(1, 64), fd as! u64, addr, (buf.len - off) as u64);
        if n <= 0 {
            if n == -4 { continue; }
            return false;
        }
        off += n;
    }
    return true;
}

fn linux_close(fd: i32) {
    if fd >= 0 { let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(3, 57), fd as! u64); }
}

fn linux_pipe2(fds: i32[2]&) -> bool {
    let addr = knix_linux_kernel::buffer_address(bytes_of(fds));
    return knix_linux_kernel::invoke(knix_linux_kernel::number(293, 59), addr, 0) == 0;
}

fn linux_stat_host_file(path: const u8[:], out: knix_linux_ro_mounts::HostStat&) -> bool {
    if path.len == 0 || path.len >= 4096 { return false; }
    var cpath: u8[>..] = [];
    cpath.append(path);
    cpath.push(0);
    let fd = knix_linux_file::open_image(cpath[..]);
    if fd < 0 { return false; }
    defer linux_close(fd);
    return knix_linux_ro_mounts::fstat_fd(fd, out) == 0 && out.is_reg;
}

fn run_linux_worker<Read, Fork>(machine: i32, read: Read, fork: Fork) -> i64 {
    if machine == 0 { return unavailable(); }
    knix_linux_startup::precompute_worker_path();
    knix_linux_startup::preopen_worker_cache_dir();
    if !linux_write_all(1, "KNIXW1\n") { return 1; }

    var cached_valid = false;
    var cached_path: u8[>..] = [];
    var cached_ino: u64 = 0;
    var cached_size: i64 = 0;
    var cached_mtime_s: i64 = 0;
    var cached_mtime_ns: u32 = 0;
    var cached_bytes: u8[>..] = [];

    var hdr: u8[4] = [0; 4];
    var payload: u8[>..] = [];
    var req = knix_worker_proto::WorkerRequest {};
    var resp: u8[>..] = [];
    var out_buf: u8[>..] = [];
    var err_buf: u8[>..] = [];
    var chunk: u8[16384] = [0; 16384];

    loop {
        if !linux_read_exact(0, hdr[..]) { return 0; }
        var hp: i64 = 0;
        let plen, hok = knix_worker_proto::read_be32(hdr[..], hp);
        if !hok || (plen as i64) <= 0 || (plen as i64) > knix_worker_proto::MAX_FRAME_BYTES { return 1; }
        payload.resize(plen as i64, 0);
        if !linux_read_exact(0, payload[..]) { return 0; }
        if !knix_worker_proto::decode_request(payload[..], req) {
            knix_worker_proto::encode_response(126, "", "knix: malformed worker request\n", resp);
            if !linux_write_all(1, resp[..]) { return 1; }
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

        // In-memory ELF image cache keyed by (path, inode, size, mtime) eliminates repeated disk reads.
        var use_cached = false;
        var st_buf = knix_linux_ro_mounts::HostStat {};
        if linux_stat_host_file(elf_view, st_buf) {
            if cached_valid && cached_path[..] == elf_view &&
               cached_ino == st_buf.inode && cached_size == st_buf.size &&
               cached_mtime_s == st_buf.mtime_sec && cached_mtime_ns == st_buf.mtime_nsec {
                use_cached = true;
            } else {
                var fresh: u8[>..] = [];
                if read(elf_view, knix_execution::MAX_IMAGE_BYTES, fresh) {
                    cached_bytes.clear();
                    cached_bytes.append(fresh[..]);
                    cached_path.clear();
                    cached_path.append(elf_view);
                    cached_ino = st_buf.inode;
                    cached_size = st_buf.size;
                    cached_mtime_s = st_buf.mtime_sec;
                    cached_mtime_ns = st_buf.mtime_nsec;
                    cached_valid = true;
                    use_cached = true;
                    knix_linux_startup::set_prehashed_image(cached_bytes[..]);
                }
            }
        } else {
            knix_linux_startup::clear_prehashed_image();
        }

        var out_p: i32[2] = [-1, -1];
        var err_p: i32[2] = [-1, -1];
        if !linux_pipe2(out_p) || !linux_pipe2(err_p) {
            linux_close(out_p[0]); linux_close(out_p[1]);
            linux_close(err_p[0]); linux_close(err_p[1]);
            knix_worker_proto::encode_response(125, "", "knix: worker pipe failed\n", resp);
            if !linux_write_all(1, resp[..]) { return 1; }
            continue;
        }

        let pid = fork();
        if pid < 0 {
            linux_close(out_p[0]); linux_close(out_p[1]);
            linux_close(err_p[0]); linux_close(err_p[1]);
            knix_worker_proto::encode_response(125, "", "knix: worker fork failed\n", resp);
            if !linux_write_all(1, resp[..]) { return 1; }
            continue;
        }
        if pid == 0 {
            linux_close(out_p[0]);
            linux_close(err_p[0]);
            let _ = knix_linux_kernel::duplicate(out_p[1], 1, 0);
            let _ = knix_linux_kernel::duplicate(err_p[1], 2, 0);
            linux_close(out_p[1]);
            linux_close(err_p[1]);
            linux_close(0);

            var sched = knix_limit_calls::SchedulingGrant {
                mem_limit_mb: req.mem_limit_mb,
                max_procs: req.max_procs,
                timeout_ms: req.timeout_ms,
                unbounded_timeout: req.timeout_ms == 0,
                output_limit_mb: req.output_limit_mb,
            };
            var ident = knix_identity_calls::IdentityGrant {};
            ident.identity.uid = req.uid;
            ident.identity.gid = req.gid;
            var ncfg = knix_net_config::NetConfig {
                block_private: (req.flags & knix_worker_proto::FLAG_BLOCK_PRIVATE) != 0,
            };
            if req.net_mode == 1 { ncfg.mode = .Loopback; }
            else if req.net_mode == 2 { ncfg.mode = .Online; }
            else { ncfg.mode = .Offline; }
            if req.hostname.len > 0 { ncfg.pod.hostname = knix_worker_proto::view(payload[..], req.hostname); }
            if req.allow_csv.len > 0 {
                let pair: const u8[:][2] = ["--egress-allow-domains", knix_worker_proto::view(payload[..], req.allow_csv)];
                var pi: i64 = 0;
                let _ = knix_net_config::parse_net_option(ncfg, pair[..], pi, false);
            }
            if req.deny_csv.len > 0 {
                let pair: const u8[:][2] = ["--egress-deny-domains", knix_worker_proto::view(payload[..], req.deny_csv)];
                var pi: i64 = 0;
                let _ = knix_net_config::parse_net_option(ncfg, pair[..], pi, false);
            }
            if (req.flags & knix_worker_proto::FLAG_SSH_ENABLED) != 0 && req.ssh_endpoint.len > 0 {
                let pair: const u8[:][2] = ["--ssh-agent", knix_worker_proto::view(payload[..], req.ssh_endpoint)];
                var pi: i64 = 0;
                let _ = knix_net_config::parse_net_option(ncfg, pair[..], pi, false);
            }
            let has_in = (req.flags & knix_worker_proto::FLAG_HAS_STDIN) != 0;
            let in_view = knix_worker_proto::view(payload[..], req.stdin_bytes);
            let cwd_view = knix_worker_proto::view(payload[..], req.cwd);
            let excl = (req.flags & knix_worker_proto::FLAG_EXCLUSIVE) != 0;
            let pre_img: const u8[:] = if use_cached { cached_bytes[..] } else { "" };
            let rc = run_with_standard_streams(argv_s[..], empty_in[..], ro_s[..], "", "", machine,
                                               sched, ident, read, fork, false, env_s[..], cwd_view,
                                               excl, rw_s[..], ncfg, elf_view, has_in, in_view, pre_img);
            let _ = knix_linux_kernel::invoke(knix_linux_kernel::number(231, 94), (rc & 255) as u64);
        }

        linux_close(out_p[1]);
        linux_close(err_p[1]);
        out_buf.clear();
        err_buf.clear();
        let out_cap: i64 = if req.output_limit_mb > 0 { (req.output_limit_mb as i64) * 1024 * 1024 } else { 4 * 1024 * 1024 };
        var ofd = out_p[0];
        var efd = err_p[0];
        while ofd >= 0 || efd >= 0 {
            var pfds: LinuxPollFd[2] = [LinuxPollFd {}, LinuxPollFd {}];
            var nfds: u64 = 0;
            var oi: i32 = -1;
            var ei: i32 = -1;
            if ofd >= 0 { oi = nfds as i32; pfds[nfds as i64] = LinuxPollFd { fd: ofd, events: 1, revents: 0 }; nfds += 1; }
            if efd >= 0 { ei = nfds as i32; pfds[nfds as i64] = LinuxPollFd { fd: efd, events: 1, revents: 0 }; nfds += 1; }
            let paddr = knix_linux_kernel::buffer_address(bytes_of(pfds));
            let pr = knix_linux_kernel::invoke(knix_linux_kernel::number(271, 73), paddr, nfds, 0, 0, 8);
            if pr < 0 {
                if pr == -4 { continue; }
                break;
            }
            if oi >= 0 && pfds[oi as i64].revents != 0 {
                let caddr = knix_linux_kernel::buffer_address(chunk[..]);
                let n = knix_linux_kernel::invoke(knix_linux_kernel::number(0, 63), ofd as! u64, caddr, chunk.len as u64);
                if n > 0 {
                    let take = if out_buf.len + n <= out_cap { n } else { out_cap - out_buf.len };
                    if take > 0 { out_buf.append(chunk[..take]); }
                } else if n == 0 || n != -4 {
                    linux_close(ofd);
                    ofd = -1;
                }
            }
            if ei >= 0 && pfds[ei as i64].revents != 0 {
                let caddr = knix_linux_kernel::buffer_address(chunk[..]);
                let n = knix_linux_kernel::invoke(knix_linux_kernel::number(0, 63), efd as! u64, caddr, chunk.len as u64);
                if n > 0 {
                    let take = if err_buf.len + n <= out_cap { n } else { out_cap - err_buf.len };
                    if take > 0 { err_buf.append(chunk[..take]); }
                } else if n == 0 || n != -4 {
                    linux_close(efd);
                    efd = -1;
                }
            }
        }
        linux_close(ofd);
        linux_close(efd);
        var wst: i32[1] = [0];
        let waddr = knix_linux_kernel::buffer_address(bytes_of(wst));
        while true {
            let wr = knix_linux_kernel::invoke(knix_linux_kernel::number(61, 260), pid as! u64, waddr, 0, 0);
            if wr >= 0 || wr != -4 { break; }
        }
        let ws = wst[0];
        let code: i32 = if (ws & 127) == 0 { (ws >> 8) & 255 } else { 128 + (ws & 127) };
        knix_worker_proto::encode_response(code, out_buf[..], err_buf[..], resp);
        if !linux_write_all(1, resp[..]) { return 1; }
    }
    return 0;
}
