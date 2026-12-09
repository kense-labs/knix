import std;
import os;
import slice_pool;
import application.futex;
import application.credential_store;
import application.guest_io;
import application.guest_memory;
import application.identity_calls;
import application.linux_calls;
import application.linux_pipes;
import application.linux_sockets;
import application.file_calls;
import application.page_calls;
import application.program_image;
import application.random_calls;
import application.resource_limit_calls;
import application.ro_mount_io;
import application.robust_futex;
import application.scheduling_calls;
import application.signal_calls;
import application.thread_calls;
import domain.execution.address_space;
import domain.execution.deadline_scheduling;
import domain.execution.fair_scheduling;
import domain.execution.guest_process;
import domain.execution.page_arena;
import domain.execution.resource_limits;
import domain.execution.scheduling;
import domain.execution.signal_mask;
import domain.execution.thread_group;
import domain.execution.futex_priority;
import domain.policy.grants;
import domain.policy.credentials;
import domain.resources.descriptor_table;
import domain.resources.pipes;
import domain.resources.unix_sockets;
import domain.resources.virtual_files;
import platform.linux_fast;
import platform.linux_kernel;
import platform.linux_startup;
import platform.linux_signal;
import platform.linux_syscall;
import platform.linux_trace;
import platform.native;
import shim.elf64;
import shim.initial_stack;
import shim.linux_aarch64.syscall;
import shim.linux_clock;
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

fn run_with_standard_streams<Read, Fork>(argv: u8[:][:], inputs: u8[:][:], ro_dirs: u8[:][:], rw_dir: const u8[:],
                                         stdin_file: const u8[:], machine: i32,
                                         scheduling: knix_limit_calls::SchedulingGrant, identity: knix_identity_calls::IdentityGrant,
                                         read: Read, fork: Fork) -> i64 {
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
    var ro_mounts = knix_ro_mount_io::HostMounts {};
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
    var stdin_bytes: u8[>..] = [];
    var has_stdin = false;
    if stdin_file.len != 0 {
        if !read(stdin_file, knix_resources::MAX_FILE_BYTES, stdin_bytes) {
            report("invalid stdin file grant");
            return 126;
        }
        has_stdin = true;
    }
    return launch(argv, knix_policy::GrantSet { stdout: true, stderr: true }, files, ro_mounts, has_stdin, stdin_bytes[..], machine as u16, scheduling, identity, read, fork);
}

fn launch<Read, Fork>(argv: u8[:][:], grants: knix_policy::GrantSet, files: const knix_resources::VirtualFiles&,
                      ro_mounts: knix_ro_mount_io::HostMounts&, has_stdin: bool, stdin_bytes: const u8[:], machine: u16,
                      scheduling: knix_limit_calls::SchedulingGrant,
                      identity: knix_identity_calls::IdentityGrant, read: Read, fork: Fork) -> i64 {
    var image: u8[>..] = [];
    if !read(argv[0], knix_execution::MAX_IMAGE_BYTES, image) {
        report("cannot read ELF image");
        return 126;
    }
    var program = knix_program::ProgramImage {};
    let read_interp = fn[ro_mounts: const knix_ro_mount_io::HostMounts&](path: const u8[:], out: u8[>..]&) -> bool {
        return knix_ro_mount_io::read_whole_file(ro_mounts, path, knix_execution::MAX_IMAGE_BYTES as i64, out);
    };
    let problem = knix_program::prepare_program_with(image, files, machine, program, read_interp);
    if problem.len != 0 {
        report(problem);
        return 126;
    }
    let plan = program.plan;
    var stack: u8[>..] = [];
    var entropy: u8[16] = [0; 16];
    if !random_bytes(entropy[..]) {
        report("cannot obtain guest startup entropy");
        return 125;
    }
    let credentials = knix_policy::launch_credentials(identity.identity);
    let stack_pointer = knix_stack::build_stack(argv, plan, entropy[..], stack, credentials);
    if stack_pointer == 0 {
        report("guest arguments exceed the initial stack limit");
        return 126;
    }

    let started = knix_platform::knix_monotonic_ms();
    if started < 0 {
        report_backend("cannot read monotonic clock", started);
        return 125;
    }
    let deadline = started + grants.timeout_ms;
    var fast_base: u64 = 0;
    var fast_map: u64 = 0;
    let child = start_traced(program, image, stack, stack_pointer, files, knix_limit_calls::arena_bytes(scheduling),
                             deadline, machine, fast_base, fast_map, fork);
    if child < 0 {
        report_backend("cannot prepare guest process", child);
        return 125;
    }
    let pid = child as i32;
    let child_signals = knix_linux_trace::begin_child_notifications(deadline);
    defer knix_linux_trace::end_child_notifications(child_signals);
    defer knix_linux_startup::unmap_fast(fast_map);
    defer knix_linux_trace::stop(pid);
    return execute(pid, deadline, plan, grants, files, ro_mounts, has_stdin, stdin_bytes, argv[0], machine, scheduling, credentials,
                   child_signals, fast_base, fast_map);
}

fn start_traced<Fork>(program: const knix_program::ProgramImage&, image: const u8[:], stack: const u8[:],
                      stack_pointer: u64, files: const knix_resources::VirtualFiles&, arena_bytes: u64,
                      deadline: i64, machine: u16, fast_base: u64&, fast_map: u64&, fork: Fork) -> i64 {
    let count = program.plan.segments.len;
    let file_count = knix_resources::snapshot_count(files);
    if count == 0 || count > knix_linux_startup::MAX_MAPPINGS || file_count > knix_linux_startup::MAX_BACKINGS {
        return knix_linux_trace::ERR_INVAL;
    }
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
    used.push(knix_linux_fast::Range { knix_execution::STACK_BASE - knix_execution::PAGE_SIZE, knix_execution::STACK_TOP });
    used.push(knix_linux_fast::Range { knix_execution::ARENA_START, knix_execution::ARENA_END });
    fast_base = knix_linux_fast::choose_base(exec_anchor, knix_resources::snapshot_bytes(files).len as u64,
                                             used[..], knix_execution::USER_END);
    var request = knix_linux_startup::Startup {
        stack_base: knix_execution::STACK_BASE,
        stack_size: knix_execution::STACK_SIZE,
        stack_pointer: stack_pointer,
        count: count as u64,
        file_count: file_count as u64,
        arena_size: arena_bytes,
        fast_base: fast_base,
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

fn execute(pid: i32, deadline: i64, plan: const knix_execution::LoadPlan&,
           grants: knix_policy::GrantSet, files: const knix_resources::VirtualFiles&,
           ro_mounts: knix_ro_mount_io::HostMounts&, has_stdin: bool, stdin_bytes: const u8[:],
           exe_path: const u8[:], machine: u16,
           scheduling: knix_limit_calls::SchedulingGrant, credentials: knix_policy::Credentials,
           child_signals: bool = false, fast_base: u64 = 0, fast_map: u64 = 0) -> i64 {
    var process = knix_execution::GuestProcess {};
    knix_execution::start_process(process);
    var frame: u64[7] = [0; 7];
    var buffer: u8[65536] = [0; 65536];
    let max_fds = knix_limit_calls::fd_limit(scheduling);
    var table = knix_resources::DescriptorTable { allocation_limit: max_fds };
    var fs = knix_io::ProcessFs {};
    fs.stdin_data.append(stdin_bytes);
    fs.exe_path.append(exe_path);
    var comm_start: i64 = exe_path.len;
    while comm_start > 0 && exe_path[comm_start - 1] != 47 { comm_start -= 1; }
    let comm_len = min(exe_path.len - comm_start, 15);
    for i in comm_len { fs.comm[i] = exe_path[comm_start + i]; }
    var pipes = knix_pipes::Pipes {};
    var pipe_rt = knix_linux_pipes::PipeRuntime {};
    var sockets = knix_unix_sockets::UnixSockets {};
    var sock_rt = knix_linux_sockets::SocketRuntime {};
    var memory = knix_execution::GuestMemory { image: plan, arena_limit: knix_limit_calls::arena_bytes(scheduling) };
    var output_left = grants.output_limit;
    var threads = knix_execution::ThreadGroup {};
    var groups = knix_credential_store::GroupStore {};
    var group_storage = slice_pool<u32> {};
    var identities: knix_policy::Credentials[knix_execution::THREAD_LIMIT] = [knix_policy::Credentials {}; knix_execution::THREAD_LIMIT];
    var priorities: knix_execution::PriorityThread[knix_execution::THREAD_LIMIT] =
        [knix_execution::PriorityThread {}; knix_execution::THREAD_LIMIT];
    var futex_vectors = knix_execution::FutexVectorStorage {};
    var actions = knix_execution::SignalActions {};
    var limits = knix_limits::Limits { open_files: knix_limits::Limit { max_fds as u64, max_fds as u64 } };
    knix_limit_calls::initialize_scheduling(limits, scheduling);
    var realtime_enabled = false;
    var deadline_enabled = false;
    var realtime_queue = knix_execution::RunQueue {};
    var fair_enabled = false;
    var fair_floor: i64 = 0;
    var previous_slot: i64 = -1;
    var fast_ids_dirty = true;
    var fast_spans_dirty = true;
    var fast_files_dirty = true;
    var last_fast_slot: i64 = -1;
    var cached_fds: i64[knix_linux_fast::MAX_FILES] = [-1; knix_linux_fast::MAX_FILES];
    if fast_map != 0 {
        let snap = if knix_resources::snapshot_bytes(files).len > 0 { fast_base + knix_linux_fast::SNAPSHOT_OFFSET } else { 0 };
        knix_linux_kernel::store_u64(fast_map + knix_linux_fast::S_SNAPSHOT, snap);
    }
    knix_execution::add_thread(threads, 0, pid, 0);
    identities[0] = credentials;
    if has_stdin { knix_resources::install_at(table, knix_resources::GuestFd { 0 }, .Input, 0, false, 0); }
    knix_io::install_streams(table, grants);
    while process.state == knix_execution::READY {
        let now = knix_platform::knix_monotonic_ms();
        if now < 0 {
            report_backend("cannot read monotonic clock", now);
            knix_execution::finish_process(process, 125);
            break;
        }
        if now >= deadline {
            report("guest timed out");
            knix_execution::finish_process(process, 124);
            break;
        }
        let single_slot = if previous_slot >= 0 { previous_slot } else { 0 };
        let single_ready = threads.active == 1 && threads.entries[single_slot].id != 0 &&
                           threads.entries[single_slot].wait.order == 0 &&
                           !knix_linux_pipes::has_waits(pipe_rt) &&
                           !knix_linux_sockets::has_waits(sock_rt) &&
                           !realtime_enabled && !fair_enabled && !deadline_enabled;
        var reserved = knix_execution::DeadlineChoice {};
        var slot: i64 = -1;
        if single_ready {
            slot = single_slot;
        } else {
            knix_execution::expire_futex(threads, now, knix_abi::ERR_TIMEDOUT, time_ns() / knix_linux_clock::NANOS_PER_MILLISECOND);
            let interrupted = knix_signals::wake_interrupted_waiters(threads, actions);
            if interrupted < 0 {
                report_backend("cannot inspect guest pending signals", interrupted);
                knix_execution::finish_process(process, 125);
                break;
            }
            let sock_woke = knix_linux_sockets::wake_waiters(pid, threads, actions, memory, table, ro_mounts, sockets, sock_rt, identities[..]);
            if sock_woke < 0 {
                report_backend("cannot inspect guest pending signals", sock_woke);
                knix_execution::finish_process(process, 125);
                break;
            }
            let pipe_woke = knix_linux_pipes::wake_waiters(pid, threads, actions, memory, table, pipes, sockets, pipe_rt, now, machine);
            if pipe_woke < 0 {
                report_backend("cannot inspect guest pending signals", pipe_woke);
                knix_execution::finish_process(process, 125);
                break;
            }
            let now_ns = if deadline_enabled { clock_ns() } else { 0 };
            knix_execution::snapshot_priority(threads, priorities[..], now_ns);
            knix_execution::inherit_priorities(priorities[..]);
            let ranked = priorities[..];
            let priority = fn[ranked: const knix_execution::PriorityThread[:]](slot: i64) -> i32 { return ranked[slot].effective; };
            var mask: u64 = 0;
            if realtime_enabled || fair_enabled || deadline_enabled {
                for index in knix_execution::THREAD_LIMIT {
                    let entry: knix_execution::GuestThread& = threads.entries[index];
                    let ready = entry.id != 0 && entry.wait.order == 0 &&
                                !knix_linux_pipes::is_waiting(pipe_rt, index) &&
                                !knix_linux_sockets::is_waiting(sock_rt, index);
                    if ready { mask |= (1 as u64) << index; }
                    if realtime_enabled {
                        knix_execution::observe_runnable(realtime_queue, entry.run_position, priority(index), ready && ranked[index].deadline_source < 0);
                    }
                }
            }
            if deadline_enabled {
                reserved = knix_execution::schedule_deadline_threads(threads, mask, now_ns, previous_slot, priorities[..]);
                reserved.active_bandwidth += knix_execution::inherited_deadline_bandwidth(priorities[..]);
            }
            slot = reserved.slot;
            if slot < 0 {
                let waiting_mask = fn[pipe_rt: const knix_linux_pipes::PipeRuntime&, sock_rt: const knix_linux_sockets::SocketRuntime&,
                                      mask: u64, deadline_enabled: bool](slot: i64) -> bool {
                    return (!deadline_enabled || (mask & ((1 as u64) << slot)) != 0) &&
                           !knix_linux_pipes::is_waiting(pipe_rt, slot) &&
                           !knix_linux_sockets::is_waiting(sock_rt, slot);
                };
                slot = knix_execution::choose_ready_thread(threads, waiting_mask, priority);
            }
            if fair_enabled {
                var cohort = knix_execution::FairCohort {};
                knix_execution::collect_fair_threads(threads, mask, priority, fair_floor, cohort);
                if cohort.total_weight > 0 {
                    let eligibility = knix_execution::fair_eligible_until(cohort, fair_floor);
                    fair_floor = cohort.minimum_ns;
                    if reserved.slot < 0 && slot >= 0 && priority(slot) == 0 {
                        let protected = knix_execution::protect_fair_thread(threads, previous_slot);
                        let candidate, _ = knix_execution::choose_fair_thread(threads, eligibility, protected);
                        slot = if candidate >= 0 { candidate } else { previous_slot };
                    }
                }
            }
        }
        if slot < 0 {
            if threads.active == 0 {
                knix_execution::finish_process(process, threads.last_status);
                break;
            }
            if reserved.release_ns != knix_execution::DEADLINE_CLOCK_LIMIT {
                knix_linux_trace::pause(false, min(1_000_000, max(1, reserved.release_ns - clock_ns())));
            } else { sleep_ms(1); }
            continue;
        }
        knix_execution::advance_thread_cursor(threads, slot);
        let thread = threads.entries[slot];
        let target = thread.kernel_id;
        if thread.reply_pending {
            let restart = if pipe_rt.reply_restart[slot] != 0 { pipe_rt.reply_restart[slot] }
                          else if sock_rt.reply_restart[slot] != 0 { sock_rt.reply_restart[slot] }
                          else { knix_futex::restart_call(thread.reply_futex) };
            pipe_rt.reply_restart[slot] = 0;
            sock_rt.reply_restart[slot] = 0;
            let reply = knix_linux_calls::reply(target, machine, thread.reply, restart);
            if reply < 0 {
                report_backend("cannot wake guest thread", reply);
                knix_execution::finish_process(process, 125);
                break;
            }
            threads.entries[slot].reply_pending = false;
        }
        previous_slot = slot;
        let position: knix_execution::FairPosition& = threads.entries[slot].fair_position;
        let realtime: knix_execution::RunPosition& = threads.entries[slot].run_position;
        let job: knix_execution::DeadlinePosition& = knix_execution::deadline_job(threads.entries[slot]);
        let schedulable = fair_enabled && position.runnable;
        let round_robin = thread.scheduling.policy == .RoundRobin;
        let deadline_task = knix_execution::has_deadline_job(thread);
        let reservation = knix_execution::running_deadline_parameters(thread);
        let charge_rate = knix_execution::deadline_charge_rate(reservation, reserved.active_bandwidth);
        let metered = schedulable || round_robin || deadline_task;
        if schedulable { knix_execution::start_fair(position, thread.scheduling); }
        let competing = threads.active > 1;
        var slice = if deadline_task { knix_execution::deadline_slice(job, charge_rate) }
                    else if competing && schedulable { position.remaining_ns }
                    else if competing && round_robin { realtime.remaining_ns } else { 0 };
        let quantum = if competing && !schedulable { knix_execution::NORMAL_QUANTUM_MS as i32 } else { 0 };
        if thread.delivery != 0 { knix_execution::deliver_signal(actions, thread.delivery); }
        let meter = if metered { knix_linux_trace::open_task_runtime(target) } else { -1 };
        let cpu_start = knix_linux_trace::task_runtime(meter);
        let wall_start = if metered { clock_ns() } else { 0 };
        let next_check = if deadline_task && reservation.reclaim { min(reserved.release_ns, reserved.inactive_at_ns) }
                         else { reserved.release_ns };
        if next_check != knix_execution::DEADLINE_CLOCK_LIMIT {
            let until_check = max(1, next_check - clock_ns());
            if slice == 0 || until_check < slice { slice = until_check; }
        }
        if fast_map != 0 {
            let can_fast = single_ready && thread.delivery == 0;
            if can_fast {
                if fast_ids_dirty || slot != last_fast_slot {
                    sync_fast_ids(fast_map, thread.id, identities[slot]);
                    fast_ids_dirty = false;
                    last_fast_slot = slot;
                }
                if fast_spans_dirty {
                    sync_fast_spans(fast_map, memory);
                    fast_spans_dirty = false;
                }
                if fast_files_dirty {
                    sync_fast_files(fast_map, table, files, cached_fds);
                    fast_files_dirty = false;
                }
                knix_linux_kernel::store_u64(fast_map + knix_linux_fast::S_ENABLED, 1);
            } else {
                knix_linux_kernel::store_u64(fast_map + knix_linux_fast::S_ENABLED, 0);
            }
        }
        let event = knix_linux_trace::next(pid, target, deadline, frame[..], thread.delivery, quantum,
                                           machine == knix_elf::AARCH64, slice, child_signals, now);
        if fast_map != 0 { flush_fast_offsets(fast_map, table, cached_fds); }
        if metered {
            let wall_elapsed = max(0, clock_ns() - wall_start);
            let cpu_end = knix_linux_trace::task_runtime(meter);
            knix_linux_trace::close_task_runtime(meter);
            let elapsed = if cpu_start >= 0 && cpu_end >= cpu_start && cpu_end > 0 { cpu_end - cpu_start } else { wall_elapsed };
            if deadline_task {
                if knix_execution::consume_deadline(job, elapsed, charge_rate) && reservation.notify_overrun {
                    knix_linux_signal::send(pid, 0, knix_execution::SIG_XCPU as i32);
                }
            } else if round_robin {
                if knix_execution::consume_round_robin(realtime, elapsed) { knix_execution::append_runnable(realtime_queue, realtime); }
            } else { knix_execution::consume_fair(position, thread.scheduling, elapsed); }
        }
        threads.entries[slot].delivery = 0;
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
                knix_execution::finish_process(process, frame[0] as i64);
            } else {
                knix_linux_pipes::cancel_thread(pipe_rt, table, slot);
                knix_linux_sockets::cancel_thread(sock_rt, table, ro_mounts, sockets, slot);
                knix_credential_store::release_groups(groups, group_storage, identities[slot].supplementary);
                knix_execution::remove_thread(threads, slot, frame[0] as i64);
            }
        } else if event == 3 {
            knix_execution::finish_process(process, frame[0] as i64);
        } else if event == 4 {
            threads.entries[slot].delivery = frame[0] as i32;
        } else if frame[0] == knix_abi::SYS_EXIT_GROUP {
            knix_execution::finish_process(process, knix_abi::exit_status(frame[1]));
        } else if frame[0] == knix_abi::SYS_EXIT {
            let code = knix_abi::exit_status(frame[1]);
            if threads.active > 1 { knix_robust::cleanup(threads, thread, memory); }
            knix_futex::cleanup_priority(threads, thread.id, memory, target);
            knix_threads::clear_on_exit(threads, thread, memory);
            if threads.active > 1 {
                let status = knix_linux_calls::exit_thread(target, machine, code as i32, deadline);
                if status < 0 {
                    report_backend("cannot finish guest thread", status);
                    knix_execution::finish_process(process, 125);
                    break;
                }
            }
            knix_linux_pipes::cancel_thread(pipe_rt, table, slot);
            knix_linux_sockets::cancel_thread(sock_rt, table, ro_mounts, sockets, slot);
            knix_credential_store::release_groups(groups, group_storage, identities[slot].supplementary);
            knix_execution::remove_thread(threads, slot, code);
        } else {
            var result = 0;
            var backend_status: i32 = 0;
            var parked = false;
            if frame[0] == knix_abi::SYS_RT_SIGRETURN {
                backend_status = knix_signals::sigreturn(target, deadline, machine);
            } else if knix_signals::is_signal_call(frame[0]) {
                let response, status = knix_signals::dispatch(pid, target, threads, actions, memory,
                                                              frame[..], deadline, machine);
                result = response;
                backend_status = status;
            } else if frame[0] == knix_abi::SYS_CLONE || frame[0] == knix_abi::SYS_CLONE3 {
                let request, validation = knix_threads::decode_clone(target, memory, frame[..]);
                if validation < 0 {
                    result = validation;
                } else if !knix_execution::scheduling_can_clone(thread.scheduling) {
                    result = knix_abi::ERR_AGAIN;
                } else {
                    let response, status = knix_threads::clone(threads, slot, request, deadline, machine);
                    result = response;
                    backend_status = status;
                    if status == 0 && response > 0 {
                        let child = knix_execution::thread_slot(threads, response as u64);
                        identities[child] = identities[slot];
                        knix_credential_store::retain_groups(groups, identities[child].supplementary);
                    }
                }
            } else if frame[0] == knix_abi::SYS_ARCH_PRCTL {
                result = arch_prctl(target, memory, frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_GETPID {
                result = 1;
            } else if frame[0] == knix_abi::SYS_GETPPID {
                result = 0;
            } else if frame[0] == knix_abi::SYS_GETPGRP {
                result = 1;
            } else if frame[0] == knix_abi::SYS_GETPGID || frame[0] == knix_abi::SYS_GETSID {
                let qpid = frame[1] & 0xffffffff;
                result = if qpid <= 1 { 1 } else { knix_abi::ERR_SRCH };
            } else if frame[0] == knix_abi::SYS_UNAME {
                result = write_uname(target, memory, frame[1], machine);
            } else if frame[0] == knix_abi::SYS_GETTIMEOFDAY {
                result = write_gettimeofday(target, memory, frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_GETRUSAGE {
                result = write_rusage(target, memory, frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_SYSINFO {
                result = write_sysinfo(target, memory, frame[1], memory.arena_limit, threads.active);
            } else if frame[0] == knix_abi::SYS_PRCTL {
                result = handle_prctl(target, memory, fs, frame[1], frame[2]);
            } else if knix_identity_calls::accepts(frame[0]) {
                let write = fn[target: i32](address: u64, data: const u8[:]) -> i64 {
                    return knix_memory::write(target, address, data);
                };
                let supplemental = knix_credential_store::group_members(groups, identities[slot].supplementary);
                result = knix_identity_calls::query(identities[slot], supplemental, memory, frame[0], frame[1], frame[2], frame[3], write);
            } else if knix_identity_calls::changes(frame[0]) {
                let current: knix_policy::Credentials& = identities[slot];
                if frame[0] == knix_abi::SYS_SETGROUPS {
                    let read = fn[target: i32](address: u64, data: u8[:]) -> i64 { return knix_memory::read(target, address, data); };
                    result = knix_identity_calls::set_groups(current, groups, group_storage, memory, frame[1], frame[2], read,
                                                           fn(_members: const u32[:]) -> i64 { return 0; });
                } else {
                    let request = knix_identity_calls::decode_change(frame[0], frame[1], frame[2], frame[3]);
                    result = knix_identity_calls::set_ids(current, request, fn(_change: knix_policy::CredentialChange) -> i64 { return 0; });
                }
                fast_ids_dirty = true;
            } else if frame[0] == knix_abi::SYS_SCHED_YIELD {
                if deadline_task { knix_execution::yield_deadline(job); }
                if realtime.ticket != 0 { knix_execution::append_runnable(realtime_queue, realtime); }
                if schedulable && competing { knix_execution::yield_fair(position); }
                result = 0;
            } else if knix_limit_calls::accepts(frame[0]) {
                let tid = frame[1] & 0xffffffff;
                let exists = frame[0] != knix_abi::SYS_PRLIMIT64 || tid <= 1 || knix_execution::thread_slot(threads, tid) >= 0;
                let call = knix_limit_calls::request(frame[0], frame[1], frame[2], frame[3], frame[4]);
                let read = fn[target: i32](address: u64, data: u8[:]) -> i64 { return knix_memory::read(target, address, data); };
                let write = fn[target: i32](address: u64, data: const u8[:]) -> i64 { return knix_memory::write(target, address, data); };
                result = knix_limit_calls::dispatch(memory, limits, exists, call, true, read, write);
            } else if knix_scheduling::priority_call(frame[0]) {
                let setting = frame[0] == knix_abi::SYS_SETPRIORITY;
                let scope, target = knix_scheduling::priority_target(frame[1], frame[2], thread.id, 1, knix_policy::GUEST_UID);
                var access = knix_scheduling::NiceAccess {};
                if knix_scheduling::matches_priority_group(scope, target, 1, knix_policy::GUEST_UID) {
                    knix_scheduling::access_nice(threads, scope, target, setting, frame[3], false, limits.nice.soft, access);
                }
                result = knix_scheduling::nice_result(scope, setting, access);
                fair_enabled = fair_enabled || access.changed;
            } else if knix_scheduling::accepts(frame[0]) {
                let tid = frame[1] & 0xffffffff;
                let selected = if tid == 0 || !knix_scheduling::takes_tid(frame[0]) { slot }
                               else { knix_execution::thread_slot(threads, tid) };
                let read = fn[target: i32](address: u64, data: u8[:]) -> i64 { return knix_memory::read(target, address, data); };
                let write = fn[target: i32](address: u64, data: const u8[:]) -> i64 { return knix_memory::write(target, address, data); };
                let reserved_bandwidth = if deadline_enabled && frame[0] == knix_abi::SYS_SCHED_SETATTR {
                    knix_execution::reserved_deadline_bandwidth(threads, selected)
                } else { 0 };
                let access = knix_scheduling::SchedulerAccess { false, scheduling.deadline, reserved_bandwidth, clock_ns() };
                result = knix_scheduling::dispatch(threads, selected, memory, frame[0], frame[1], frame[2], frame[3], frame[4],
                                                   access, limits, read, write);
                if result == 0 && selected >= 0 {
                    let parameters = threads.entries[selected].scheduling;
                    realtime_enabled = realtime_enabled || parameters.priority > 0;
                    deadline_enabled = deadline_enabled || parameters.policy == .Deadline;
                    fair_enabled = fair_enabled || knix_execution::weighted_scheduling(parameters);
                }
            } else if frame[0] == knix_abi::SYS_GETTID {
                result = thread.id;
            } else if frame[0] == knix_abi::SYS_SET_TID_ADDRESS {
                threads.entries[slot].clear_tid = frame[1];
                result = thread.id;
            } else if frame[0] == knix_abi::SYS_SET_ROBUST_LIST {
                result = knix_robust::set_list(threads.entries[slot], frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_GET_ROBUST_LIST {
                result = knix_robust::get_list(threads, slot, memory, frame[1], frame[2], frame[3]);
            } else if knix_futex::is_futex_call(frame[0]) {
                let response, waits = knix_futex::dispatch(threads, slot, futex_vectors, memory, frame[..], deadline);
                result = response;
                parked = waits;
            } else if frame[0] == knix_abi::SYS_CLOCK_GETTIME {
                result = knix_futex::clock_gettime(target, memory, frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_CLOCK_GETRES {
                result = knix_futex::clock_getres(target, memory, frame[1], frame[2]);
            } else if frame[0] == knix_abi::SYS_GETRANDOM {
                let write = fn[target: i32, deadline: i64](address: u64, data: const u8[:]) -> i64 {
                    if knix_platform::knix_monotonic_ms() >= deadline { return knix_abi::ERR_TIMEDOUT; }
                    return knix_memory::write(target, address, data);
                };
                result = knix_random_calls::getrandom(memory, frame[1], frame[2], frame[3], write);
            } else if frame[0] == knix_abi::SYS_MMAP || frame[0] == knix_abi::SYS_MPROTECT ||
                      frame[0] == knix_abi::SYS_MUNMAP {
                let response, status = knix_pages::apply(target, memory, table, ro_mounts, frame[..], deadline, machine);
                result = response;
                backend_status = status;
                fast_spans_dirty = true;
            } else if frame[0] == knix_abi::SYS_PIPE || frame[0] == knix_abi::SYS_PIPE2 {
                let flags = if frame[0] == knix_abi::SYS_PIPE2 { frame[2] & 0xffffffff } else { 0 };
                result = knix_linux_pipes::create_pipe(target, memory, table, pipes, frame[1], flags);
                fast_files_dirty = true;
            } else if frame[0] == knix_abi::SYS_EPOLL_CREATE || frame[0] == knix_abi::SYS_EPOLL_CREATE1 {
                result = knix_linux_pipes::epoll_create(table, frame[0], frame[1]);
                fast_files_dirty = true;
            } else if frame[0] == knix_abi::SYS_EPOLL_CTL {
                result = knix_linux_pipes::epoll_ctl(target, memory, table, pipes, sockets, pipe_rt, frame[1], frame[2] & 0xffffffff,
                                                     frame[3], frame[4], machine);
            } else if frame[0] == knix_abi::SYS_EVENTFD || frame[0] == knix_abi::SYS_EVENTFD2 {
                result = knix_linux_pipes::eventfd_create(table, frame[0], frame[1], frame[2]);
                fast_files_dirty = true;
            } else if frame[0] == knix_abi::SYS_TIMERFD_CREATE {
                result = knix_linux_pipes::timerfd_create(table, pipe_rt, frame[1], frame[2]);
                fast_files_dirty = true;
            } else if frame[0] == knix_abi::SYS_TIMERFD_SETTIME {
                result = knix_linux_pipes::timerfd_settime(target, memory, table, pipe_rt, frame[1], frame[2] & 0xffffffff,
                                                           frame[3], frame[4], now);
            } else if frame[0] == knix_abi::SYS_TIMERFD_GETTIME {
                result = knix_linux_pipes::timerfd_gettime(target, memory, table, pipe_rt, frame[1], frame[2], now);
            } else if knix_linux_pipes::is_readiness_call(frame[0]) {
                let response, waits = knix_linux_pipes::submit_readiness(target, slot, memory, table, pipes, sockets, pipe_rt,
                                                                         frame[0], frame[..], now, machine);
                result = response;
                parked = waits;
            } else if knix_linux_sockets::is_socket_call(frame[0]) {
                let response, waits = knix_linux_sockets::dispatch(target, pid, slot, memory, table, ro_mounts, fs,
                                                                   sockets, sock_rt, identities[slot], frame[..]);
                result = response;
                parked = waits;
                fast_files_dirty = true;
            } else if frame[0] == knix_abi::SYS_IOCTL && (frame[2] & 0xffffffff) == knix_linux_sockets::FIONREAD {
                let fion_res, handled = knix_linux_sockets::fionread_ioctl(target, memory, table, sockets, frame[1], frame[3]);
                if handled {
                    result = fion_res;
                } else {
                    result = knix_io::dispatch(target, memory, files, ro_mounts, table, fs, sockets, frame[..], buffer[..],
                                               output_left, deadline, machine);
                }
            } else {
                let pipe_desc = knix_linux_pipes::pipe_endpoint(table, frame[0], frame[1]);
                let sock_desc = if pipe_desc < 0 { knix_linux_sockets::socket_io_endpoint(table, frame[0], frame[1]) } else { -1 };
                if pipe_desc >= 0 {
                    let response, waits = knix_linux_pipes::submit_pipe(target, pid, slot, memory, table, pipes, pipe_rt,
                                                                        pipe_desc, frame[0], frame[2], frame[3], now);
                    result = response;
                    parked = waits;
                } else if sock_desc >= 0 {
                    let response, waits = knix_linux_sockets::submit_io(target, pid, slot, memory, table, ro_mounts,
                                                                        sockets, sock_rt, identities[slot],
                                                                        sock_desc, frame[0], frame[2], frame[3]);
                    result = response;
                    parked = waits;
                } else {
                    result = knix_io::dispatch(target, memory, files, ro_mounts, table, fs, sockets, frame[..], buffer[..],
                                               output_left, deadline, machine);
                    if frame[0] != knix_abi::SYS_WRITE && frame[0] != knix_abi::SYS_WRITEV &&
                       frame[0] != knix_abi::SYS_FSTAT && frame[0] != knix_abi::SYS_FSTATFS {
                        fast_files_dirty = true;
                    }
                }
            }
            if parked {
                knix_execution::remove_runnable(realtime);
                if thread.scheduling.policy == .Deadline {
                    knix_execution::block_deadline(threads.entries[slot].deadline_position, thread.scheduling.deadline);
                }
            }
            if (result == knix_abi::ERR_TIMEDOUT && !knix_futex::is_futex_call(frame[0])) ||
               backend_status == knix_abi::ERR_TIMEDOUT {
                report("guest timed out");
                knix_execution::finish_process(process, 124);
            } else if backend_status < 0 {
                report_backend("guest operation lost synchronization", backend_status);
                knix_execution::finish_process(process, 125);
            } else if !parked && frame[0] != knix_abi::SYS_RT_SIGRETURN {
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

fn write_uname(pid: i32, memory: const knix_execution::GuestMemory&, addr: u64, machine: u16) -> i64 {
    if addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < 390 {
        return knix_abi::ERR_FAULT;
    }
    var buf: u8[390] = [0; 390];
    copy_uts_field(buf[..], 0, "Linux");
    copy_uts_field(buf[..], 65, "knix");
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

fn write_rusage(pid: i32, memory: const knix_execution::GuestMemory&, who_raw: u64, addr: u64) -> i64 {
    let who = (who_raw & 0xffffffff) as! i32;
    if who != 0 && who != -1 && who != 1 { return knix_abi::ERR_INVAL; }
    if addr == 0 || knix_execution::accessible(memory, knix_execution::GuestAddress { addr }, knix_execution::CAN_WRITE) < 144 {
        return knix_abi::ERR_FAULT;
    }
    let zeros: u8[144] = [0; 144];
    return if knix_memory::write(pid, addr, zeros[..]) == 144 { 0 } else { knix_abi::ERR_FAULT };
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

fn handle_prctl(pid: i32, memory: const knix_execution::GuestMemory&, fs: knix_io::ProcessFs&, option: u64, arg2: u64) -> i64 {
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
    if opt == 3 { return 0; }
    if opt == 4 { return if arg2 <= 1 { 0 } else { knix_abi::ERR_INVAL }; }
    if opt == 23 { return 0; }
    if opt == 38 { return if arg2 == 1 { 0 } else { knix_abi::ERR_INVAL }; }
    if opt == 39 { return 1; }
    return knix_abi::ERR_INVAL;
}
