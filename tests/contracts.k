import knix_core.domain.execution.image_mappings;
import knix_core.application.darwin_events;
import knix_core.application.darwin_threads;
import knix_core.application.darwin_text;
import knix_core.application.windows_sockets;
import knix_core.application.guest_netlink;
import knix_core.shim.linux_netlink;
import knix_core.platform.windows_workspace_transport;
import knix_core.platform.windows_workspace;
import knix_core.application.windows_paths;
import knix_core.application.windows_space;
import knix_core.application.page_requests;
import knix_core.application.windows_pages;
import knix_core.application.windows_address_spaces;
import slice_pool;
import knix_core.application.windows_workspace_files;
import knix_core.application.windows_directory_grants;
import knix_core.application.file_snapshots;
import knix_core.application.optee_deadline;
import knix_core.application.optee_fixtures;
import knix_core.application.optee_guest;
import knix_core.application.resource_limit_calls;
import knix_core.domain.attestation.launch;
import knix_core.domain.execution.address_space;
import knix_core.domain.execution.clock_wait;
import knix_core.domain.execution.cpu_time;
import knix_core.domain.execution.guest_process;
import knix_core.domain.execution.page_arena;
import knix_core.domain.execution.pid_namespace;
import knix_core.domain.execution.program_budget;
import knix_core.domain.execution.process_group;
import knix_core.domain.execution.shared_views;
import knix_core.domain.execution.resource_limits;
import knix_core.domain.execution.scheduling;
import knix_core.domain.execution.fair_scheduling;
import knix_core.domain.execution.deadline_scheduling;
import knix_core.domain.execution.signal_mask;
import knix_core.domain.execution.thread_group;
import knix_core.domain.snapshot.image;
import knix_core.domain.execution.timers;
import knix_core.domain.execution.futex_priority;
import knix_core.domain.policy.credentials;
import knix_core.domain.policy.grants;
import knix_core.domain.policy.identity;
import knix_core.domain.policy.net_policy;
import knix_core.domain.policy.ssh_agent;
import knix_core.domain.policy.syscall_filter;
import knix_core.domain.policy.user_namespace;
import knix_core.domain.resources.descriptor_table;
import knix_core.domain.resources.device_nodes;
import knix_core.domain.resources.event_counters;
import knix_core.domain.resources.event_polls;
import knix_core.domain.resources.file_locks;
import knix_core.domain.resources.file_metadata;
import knix_core.domain.resources.pipes;
import knix_core.domain.execution.timer_descriptors;
import knix_core.domain.resources.ro_mounts;
import knix_core.domain.resources.terminals;
import knix_core.domain.resources.unix_sockets;
import knix_core.domain.resources.virtual_files;
import knix_core.domain.resources.workspace;
import knix_core.platform.host_file;
import knix_core.platform.linux_audit;
import knix_core.platform.linux_fast;
import knix_core.platform.linux_signal;
import knix_core.platform.linux_trace;
import knix_core.shim.elf64;
import knix_core.shim.initial_stack;
import knix_core.shim.linux_resource_limits;
import knix_core.shim.optee;
import knix_core.shim.sev_snp.report;
import knix_core.shim.x86_64.code_map;
import knix_core.shim.x86_64.sfi_emit;
import knix_core.shim.x86_64.user_mode;
import knix_core.shim.aarch64.user_mode;

namespace knix_tests;

fn put_at(bytes: u8[:], offset: i64, value: u64, width: i64) {
    for i in width { bytes[offset + i] = ((value >> (8 * i)) & 255) as u8; }
}

fn fixture_elf(bytes: u8[:]) {
    bytes[0] = 127;
    bytes[1] = 69;
    bytes[2] = 76;
    bytes[3] = 70;
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    put_at(bytes, 16, 2, 2);
    put_at(bytes, 18, 62, 2);
    put_at(bytes, 20, 1, 4);
    put_at(bytes, 24, 0x400078, 8);
    put_at(bytes, 32, 64, 8);
    put_at(bytes, 52, 64, 2);
    put_at(bytes, 54, 56, 2);
    put_at(bytes, 56, 1, 2);
    put_at(bytes, 64, 1, 4);
    put_at(bytes, 68, 5, 4);
    put_at(bytes, 80, 0x400000, 8);
    put_at(bytes, 96, 128, 8);
    put_at(bytes, 104, 4096, 8);
    put_at(bytes, 112, 4096, 8);
}

struct WorkspaceFixture {
    data: u8[16384] = [0; 16384],
    reads: u8[16384] = [0; 16384],
}

fn check_workspace_elf() {
    // Program headers can straddle the prefetch boundary or the mapped page.
    let base = knix_execution::ARENA_START;
    let offset: i64 = 12288;
    let length: i64 = 4096;
    let change = knix_pages::PageChange {
        action: knix_pages::MAP, range: knix_execution::PageRange { base, base + 4096 },
        permissions: knix_execution::CAN_EXEC | knix_execution::CAN_READ, offset: offset as u64
    };
    for ph in [64, 8180, 12000, 12280] {
        var source = WorkspaceFixture {};
        let data = source.data[..];
        fixture_elf(data[..]);
        put_at(data[..], 16, 3, 2);
        put_at(data[..], 24, 0, 8);
        put_at(data[..], 32, ph as u64, 8);
        put_at(data[..], 72, (offset + 128) as u64, 8);
        put_at(data[..], 80, 0x400080, 8);
        put_at(data[..], 96, 3, 8);
        put_at(data[..], 104, 3, 8);
        if ph != 64 { data[ph..ph + 56].move_from(data[64..120]); }
        data[offset + 128..offset + 131].move_from("\x90\x90\xc3");
        let read = fn[source: WorkspaceFixture&](pos: u64, out: u8[:]) -> bool {
            let start = pos as i64;
            for i in out.len {
                assert(source.reads[start + i] == 0);
                source.reads[start + i] = 1;
                out[i] = source.data[start + i];
            }
            return true;
        };
        var loaded: u8[>..] = [];
        var code = knix_x64_code::CodeMap {};
        assert(knix_windows_pages::prepare_workspace(data.len as u64, read, change, loaded, code));
        assert(loaded.len == length && loaded[..] == data[offset..]);
        assert(code.original[..] == "\x90\x90\xc3" && code.regions[0].address == base + 128);
        assert(source.reads[9000] == 0);
        let short = fn(_pos: u64, _out: u8[:]) -> bool { return false; };
        knix_x64_code::reset(code);
        assert(!knix_windows_pages::prepare_workspace(data.len as u64, short, change, loaded, code));
        assert(code.regions.len == 0);
    }
}

fn check_initial_text_reservation() {
    var bytes: u8[8193] = [0; 8193];
    fixture_elf(bytes[..]);
    put_at(bytes[..], 16, 3, 2);
    put_at(bytes[..], 24, 0, 8);
    put_at(bytes[..], 56, 2, 2);
    put_at(bytes[..], 72, 256, 8);
    put_at(bytes[..], 80, 0x400100, 8);
    put_at(bytes[..], 96, 1, 8);
    put_at(bytes[..], 104, 1, 8);
    // A writable section in the last page with a hole in front.
    put_at(bytes[..], 120, 1, 4);
    put_at(bytes[..], 124, 6, 4);
    put_at(bytes[..], 128, 8192, 8);
    put_at(bytes[..], 136, 0x403000, 8);
    put_at(bytes[..], 152, 1, 8);
    put_at(bytes[..], 160, 4096, 8);
    put_at(bytes[..], 168, 4096, 8);
    bytes[256] = 195;
    let read = fn[data: const u8[:] = bytes[..]](pos: u64, out: u8[:]) -> bool {
        let start = pos as i64;
        if start < 0 || start + out.len > data.len { return false; }
        out.move_from(data[start..start + out.len]);
        return true;
    };
    let base = knix_execution::ARENA_START;
    let access = knix_execution::CAN_READ | knix_execution::CAN_EXEC;
    for pages in 1..6 {
        var code = knix_x64_code::CodeMap {};
        var loaded: u8[>..] = [];
        let range = knix_execution::PageRange { base, base + (pages as u64) * 4096 };
        let change = knix_pages::PageChange { action: knix_pages::MAP, range: range, permissions: access };
        let ok = knix_windows_pages::prepare_workspace(8193, read, change, loaded, code);
        assert(ok == (pages == 1 || pages == 4));
        if !ok { assert(code.regions.len == 0); continue; }
        var arena = knix_execution::PageArena {};
        let empty = knix_execution::PageArena {};
        assert(knix_execution::with_mapping(empty, range, access, arena));
        assert(knix_windows_pages::restrict_text(arena, change, code));
        assert(knix_execution::arena_access(arena, base, knix_execution::CAN_EXEC) == 4096);
        assert(knix_x64_code::permits_entry(code, base + 256));
        assert(!knix_x64_code::permits_entry(code, base + 8192));
        if pages == 4 {
            var holes = knix_execution::PageArena {};
            assert(knix_windows_pages::with_holes(empty, change, 12288, holes));
            assert(knix_execution::arena_access(holes, base + 12288, 0) == 4096);
            assert(knix_execution::page_permissions(arena, base + 4096) == knix_execution::CAN_READ);
        }
    }
}

fn check_elf() {
    var bytes: u8[128] = [0; 128];
    fixture_elf(bytes[..]);
    var plan = knix_execution::LoadPlan {};
    assert(knix_elf::plan_load(bytes[..], plan) == 0);
    assert(plan.entry.value == 0x400078);
    assert(plan.program_headers.value == 0x400040);
    assert(plan.segments.len == 1);
    assert(plan.mapped_bytes == 4096);
    assert(knix_execution::permits(plan, plan.entry, 8, knix_execution::CAN_READ));
    assert(!knix_execution::permits(plan, plan.entry, 8, knix_execution::CAN_WRITE));
    assert(!knix_execution::permits(plan, plan.entry, 0xffffffffffffffff, knix_execution::CAN_READ));
    var link = knix_elf::LinkInfo {};
    put_at(bytes[..], 18, knix_elf::AARCH64, 2);
    assert(knix_elf::plan_elf(bytes[..], plan, link, knix_elf::EXECUTABLE_BIAS) == 0);
    assert(link.machine == knix_elf::AARCH64);
    put_at(bytes[..], 18, knix_elf::X86_64, 2);
    assert(knix_elf::plan_load(bytes[..119], plan) == knix_elf::INVALID_ELF);
    assert(plan.segments.len == 0);
    put_at(bytes[..], 64, 3, 4);
    assert(knix_elf::plan_load(bytes[..], plan) == knix_elf::INVALID_ELF);
    put_at(bytes[..], 64, 1, 4);
    put_at(bytes[..], 16, 1, 2);
    assert(knix_elf::plan_load(bytes[..], plan) == knix_elf::UNSUPPORTED_ELF);
    put_at(bytes[..], 16, 2, 2);
    put_at(bytes[..], 68, 7, 4);
    assert(knix_elf::plan_load(bytes[..], plan) == knix_elf::UNSUPPORTED_LAYOUT);
    put_at(bytes[..], 68, 5, 4);
    put_at(bytes[..], 104, 127, 8);
    assert(knix_elf::plan_load(bytes[..], plan) == knix_elf::INVALID_ELF);
    fixture_elf(bytes[..]);
    put_at(bytes[..], 32, 0xffffffffffffffff, 8);
    assert(knix_elf::plan_load(bytes[..], plan) == knix_elf::INVALID_ELF);
}

fn check_elf_interpreter() {
    var bytes: u8[256] = [0; 256];
    fixture_elf(bytes[..]);
    put_at(bytes[..], 56, 2, 2);
    put_at(bytes[..], 96, bytes.len, 8);
    put_at(bytes[..], 120, 3, 4);
    put_at(bytes[..], 128, 176, 8);
    put_at(bytes[..], 152, 65, 8);
    bytes[176] = 47;
    for i in 177..240 { bytes[i] = 97; }

    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    assert(knix_elf::plan_elf(bytes[..], plan, link, knix_elf::EXECUTABLE_BIAS) == 0);
    assert(link.interpreter_start == 176 && link.interpreter_length == 64);
    bytes[239] = 0;
    assert(knix_elf::plan_load(bytes[..], plan) == knix_elf::INVALID_ELF);
    bytes[239] = 97;
    bytes[240] = 97;
    assert(knix_elf::plan_load(bytes[..], plan) == knix_elf::INVALID_ELF);
}

fn check_stack() {
    var stack: u8[>..] = [];
    var filename: u8[..7] = [];
    filename.append("./hello");
    var tail: u8[..1] = [];
    tail.push(120);
    let argv = [filename[..], tail[..0], tail[..]];
    let plan = knix_execution::LoadPlan {
        entry: knix_execution::GuestAddress { 0x400078 },
        program_headers: knix_execution::GuestAddress { 0x400040 },
        header_count: 1,
    };
    let entropy: u8[16] = [7; 16];
    let pointer = knix_stack::build_stack(argv[..], plan, entropy[..], stack);
    assert(pointer % 16 == 0);
    assert(pointer + (stack.len as u64) == knix_execution::STACK_TOP);
    assert(knix_elf::le64(stack, 0) == 3);
    assert(knix_elf::le64(stack, 8) == pointer + 288);
    assert(knix_elf::le64(stack, 16) == pointer + 296);
    assert(knix_elf::le64(stack, 24) == pointer + 297);
    assert(knix_elf::le64(stack, 32) == 0);
    assert(knix_elf::le64(stack, 40) == 0);
    assert(knix_elf::le64(stack, 48) == 3);
    assert(knix_elf::le64(stack, 56) == plan.program_headers.value);
    assert(knix_elf::le64(stack, 96) == 6);
    assert(knix_elf::le64(stack, 104) == knix_execution::PAGE_SIZE);
    assert(knix_elf::le64(stack, 112) == 9);
    assert(knix_elf::le64(stack, 120) == plan.entry.value);
    assert(knix_elf::le64(stack, 208) == 25);
    assert(knix_elf::le64(stack, 216) == pointer + 299);
    assert(knix_elf::le64(stack, 256) == 17);
    assert(knix_elf::le64(stack, 264) == 100);
    assert(stack[288..299] == "./hello\x00\x00x\x00");
    assert(stack[299..315] == entropy[..]);
    assert(knix_stack::build_stack(argv[..0], plan, entropy[..], stack) == 0 && stack.len == 0);

    let env: const u8[:][1] = ["X=y"];
    let path = "/bin/replacement";
    let size = knix_stack::stack_size(argv[..], env[..], path);
    stack.resize(size, 0);
    let replaced = knix_stack::build_into(argv[..], plan, entropy[..], knix_execution::STACK_TOP, stack[..], env[..], path);
    let env_pointer = knix_elf::le64(stack, 40);
    assert(knix_elf::le64(stack, 48) == 0 && env_pointer == replaced + 307);
    assert(stack[307..311] == "X=y\x00");
    assert(knix_elf::le64(stack, 232) == 31 && knix_elf::le64(stack, 240) == replaced + 311);
    assert(stack[311..311 + path.len] == path && stack[311 + path.len] == 0);
}

fn check_linux_signal_projection() {
    assert(bytes_of([knix_linux_signal::Info {}]).len == 128);
    assert(bytes_of([knix_linux_signal::PeekRequest {}]).len == 16);

    var trap = knix_linux_signal::Info { number: knix_linux_signal::TRAP, code: knix_linux_signal::SI_KERNEL };
    assert(knix_linux_signal::bootstrap_trap(trap, false));
    assert(!knix_linux_signal::bootstrap_trap(trap, true));
    trap.code = knix_linux_signal::TRAP_BRKPT;
    assert(knix_linux_signal::bootstrap_trap(trap, true));
    assert(!knix_linux_signal::bootstrap_trap(trap, false));
    for code in [knix_linux_signal::SI_USER, knix_linux_signal::SI_QUEUE, knix_linux_signal::SI_TKILL] {
        trap.code = code;
        assert(!knix_linux_signal::bootstrap_trap(trap, false));
        assert(!knix_linux_signal::bootstrap_trap(trap, true));
    }
    let controller: i32 = 412;
    var external = knix_linux_signal::Info { number: 10, code: knix_linux_signal::SI_QUEUE,
                                             sender: 619, uid: 37, payload: 0x1234 };
    assert(knix_linux_signal::project_delivery(external, controller) == .Projected);
    assert(external.sender == 0 && external.uid == 0 && external.payload == 0);

    var local = knix_linux_signal::Info { number: 10, code: knix_linux_signal::SI_QUEUE,
                                          sender: controller, uid: 37, payload: 0x1234 };
    assert(knix_linux_signal::project_delivery(local, controller) == .Projected);
    assert(local.sender == 1 && local.uid == 1000 && local.payload == 0x1234);

    var stopped = knix_linux_signal::Info { number: knix_linux_signal::STOP,
                                            code: knix_linux_signal::SI_TKILL, sender: controller };
    assert(knix_linux_signal::project_delivery(stopped, controller) == .SchedulingStop);
    stopped.sender = 619;
    assert(knix_linux_signal::project_delivery(stopped, controller) == .Projected);

    var fault = knix_linux_signal::Info { number: 11, code: 1, sender: 0x1234, uid: 37, payload: 0x5678 };
    assert(knix_linux_signal::project_delivery(fault, controller) == .Ordinary);
    assert(fault.sender == 0x1234 && fault.uid == 37 && fault.payload == 0x5678);
}

fn check_process_groups() {
    var registry = knix_execution::ProcessRegistry {};
    knix_execution::start_group(registry);
    registry.entries[0].cpu = knix_execution::CpuTime { 5, 7 };
    let root = registry.entries[0];
    let pid = knix_execution::add_child(registry, 0, 1);
    assert(registry.entries[1].pgid == root.pgid && registry.entries[1].sid == root.sid);
    assert(registry.entries[1].cpu == knix_execution::CpuTime {});
    registry.entries[1].cpu = knix_execution::CpuTime { 9, 11 };
    assert(knix_execution::set_process_group(registry, 0, pid, 0) == .None);
    assert(!knix_execution::orphaned(registry, 1));
    let child_group = knix_execution::select_process_id(root, -pid);
    assert(knix_execution::stop_process(registry.entries[1], knix_execution::SIG_STOP as u32));
    let stopped, event, exists = knix_execution::find_child(registry, root.pid, child_group, true, false);
    assert(stopped == 1 && event == .Stopped && exists);
    assert(knix_execution::child_wait_status(registry.entries[1], event) == 0x137f);
    knix_execution::collect_child(registry, stopped, event);
    assert(registry.entries[1].stopped && registry.entries[1].stop_report == 0);
    assert(knix_execution::continue_process(registry.entries[1]));
    let resumed, changed, still_exists = knix_execution::find_child(registry, root.pid, child_group, true, true);
    assert(resumed == 1 && changed == .Continued && still_exists);
    assert(knix_execution::child_wait_status(registry.entries[1], changed) == 0xffff);
    knix_execution::collect_child(registry, resumed, changed);
    assert(!registry.entries[1].stopped && !registry.entries[1].continue_report);
    assert(registry.entries[0].waited_cpu == knix_execution::CpuTime {});
    assert(knix_execution::start_session(registry, 1) == .Permission);
    let grandchild = knix_execution::add_child(registry, 1, 2);
    assert(knix_execution::start_session(registry, 2) == .None);
    assert(knix_execution::set_process_group(registry, 1, grandchild, 0) == .Permission);
    registry.entries[2].cpu = knix_execution::CpuTime { 13, 17 };
    knix_execution::exit_child(registry, 2, knix_execution::ProcessExit {});
    knix_execution::collect_child(registry, 2, .Exited);
    assert(registry.entries[1].waited_cpu == knix_execution::CpuTime { 13, 17 });
    assert(registry.entries[0].waited_cpu == knix_execution::CpuTime {});

    knix_execution::exit_child(registry, 1, knix_execution::ProcessExit {});
    knix_execution::collect_child(registry, 1, .Exited);
    assert(registry.entries[0].waited_cpu == knix_execution::CpuTime { 22, 28 });
    knix_execution::add_child(registry, 0, 1);
    registry.entries[1].cpu = knix_execution::CpuTime { 2, 3 };
    knix_execution::exit_child(registry, 1, knix_execution::ProcessExit {});
    knix_execution::collect_child(registry, 1, .Exited, false);
    assert(registry.entries[0].waited_cpu == knix_execution::CpuTime { 22, 28 });

    let creator = root.pid + 20;
    let thread_child = knix_execution::add_child(registry, 0, 1, -1, 0, creator);
    let selected = knix_execution::select_process_id(root, thread_child);
    knix_execution::exit_child(registry, 1, knix_execution::ProcessExit {});
    let _, _, belongs_to_leader = knix_execution::find_child(registry, root.pid, selected, false, false, true, root.pid);
    assert(!belongs_to_leader);
    let created, creator_event, belongs_to_creator = knix_execution::find_child(registry, root.pid, selected, false, false, true, creator);
    assert(created == 1 && creator_event == .Exited && belongs_to_creator);
    knix_execution::reassign_child_threads(registry, root.pid, creator, root.pid);
    let adopted, adopted_event, belongs_to_adopter = knix_execution::find_child(registry, root.pid, selected, false, false, true, root.pid);
    assert(adopted == 1 && adopted_event == .Exited && belongs_to_adopter);
}

fn check_vfork_ownership() {
    var registry = knix_execution::ProcessRegistry {};
    knix_execution::start_group(registry);
    let space = registry.entries[0].address_space;
    let caller = registry.entries[0].pid;
    knix_execution::add_child(registry, 0, 1, space, caller);
    knix_execution::set_dumpable(registry, 1, false);
    assert(!registry.entries[0].dumpable && !registry.entries[1].dumpable);
    assert(knix_execution::address_space_users(registry, space) == 2);
    assert(knix_execution::awaiting_vfork(registry, caller));
    assert(!knix_execution::awaiting_vfork(registry, registry.entries[1].pid));
    let replacement = knix_execution::unused_address_space(registry);
    assert(replacement != space && knix_execution::exec_process(registry, 1, replacement));
    assert(!registry.entries[0].dumpable && registry.entries[1].dumpable);
    assert(knix_execution::address_space_users(registry, space) == 1);
    assert(!knix_execution::awaiting_vfork(registry, caller));
    knix_execution::add_child(registry, 0, 2, space, caller);
    assert(knix_execution::awaiting_vfork(registry, caller));
    knix_execution::exit_child(registry, 2, knix_execution::ProcessExit {});
    knix_execution::add_child(registry, 0, 3, 2);
    assert(!registry.entries[3].dumpable);
    knix_execution::set_dumpable(registry, 0, true);
    assert(registry.entries[2].dumpable && !registry.entries[3].dumpable);
    assert(!knix_execution::awaiting_vfork(registry, caller));
    assert(knix_execution::address_space_users(registry, space) == 1);
}

fn check_contracts() {
    check_threads();
    check_futex_priorities();
    check_deadline_inheritance();
    check_futex_wake_order();
    check_scheduling();
    check_fair_scheduling();
    check_deadline_scheduling();
    check_deadline_reclaim();
    check_process_groups();
    check_vfork_ownership();
    check_dynamic_quotas();
    check_file_locks();
    check_ro_mounts();
    check_unix_sockets();
    check_guest_netlink();
    check_poll_rounds();
    check_image_mappings();
    check_domain_modules();
    check_linux_fast();
    check_signal_queue();
    check_timer_descriptors();
    check_linux_signal_projection();
    check_syscall_record();
    check_host_file();
    check_elf();
    check_workspace_elf();
    check_initial_text_reservation();
    check_elf_interpreter();
    check_stack();
    check_snp_report();
    check_tee_deadline();
    check_tee_caller();
    check_tee_fixture_ranges();
    check_tee_page_attributes();
    check_descriptors();
    check_input_snapshot();
    check_directories();
    check_page_arena();
    check_executable_region_replacement();
    check_packed_code_marks();
    check_parked_images();
    check_parked_code();
    check_deferred_code();
    let lea32 = knix_x64_user::decode("\x67\x8d\x51\xff");
    assert(lea32.op == .Address && lea32.length == 4 && lea32.dst.width == 4 && lea32.intercept);
    assert(knix_x64_user::decode("\x67\x8d\x51").length == 0);
    assert(knix_x64_user::decode("\x67\x8d\xd1").length == 0);
    assert(knix_x64_user::decode("\x67\x8b\x51\xff").length == 0);
    var final_call = knix_x64_code::CodeMap {};
    assert(knix_x64_code::index(final_call, 0x20000, "\xb8\x3c\x00\x00\x00\x0f\x05"));
    assert(knix_x64_code::seal(final_call, false) && !knix_x64_code::permits_entry(final_call, 0x20007));
    var incomplete_block = knix_x64_code::CodeMap {};
    assert(knix_x64_code::index(incomplete_block, 0x20000, "\x90"));
    assert(!knix_x64_code::seal(incomplete_block, false));
    let tls_call = knix_x64_user::decode("\x66\x66\x48\xe8\x5b\xe7\xf4\xff");
    assert(tls_call.length == 8 && tls_call.flow == .Call && tls_call.intercept && tls_call.displacement < 0);
    assert(knix_x64_user::decode("\x66\x66\x48\xe8\x5b\xe7\xf4").length == 0);
    let hint = knix_x64_user::decode("\x0f\x18\x4e\x40");
    assert(hint.length == 4 && hint.op == .Prefetch && hint.intercept);
    assert(knix_x64_user::decode("\x0f\x18\x4e").length == 0);
    assert(knix_x64_user::decode("\x66\x0f\x71\xd4\x08").length == 5);
    assert(knix_x64_user::decode("\x66\x0f\x71\xd4").length == 0);
    let stream = knix_x64_user::decode("\x66\x0f\xe7\x07");
    assert(stream.op == .VectorMove && stream.aligned && stream.intercept && stream.dst.width == 16);
    assert(stream.dst.location == .Memory && stream.src.reg == 0);
    assert(knix_x64_user::decode("\x66\x0f\xe7\xc7").length == 0);
    assert(knix_x64_user::decode("\x0f\xae\xf8").length == 3);
    assert(knix_x64_user::decode("\x0f\x59\xc1").length == 3);
    let ret_pop = knix_x64_user::decode("\xc2\x08\x00");
    assert(ret_pop.flow == .Return && ret_pop.intercept && ret_pop.length == 3 && ret_pop.immediate == 8);
    assert(knix_x64_user::decode("\xc2\x08").length == 0);
    let pop_slot = knix_x64_user::decode("\x41\x8f\x85\xc0\x44\x00\x00");
    assert(pop_slot.op == .Pop && pop_slot.intercept && pop_slot.dst.location == .Memory);
    assert(pop_slot.dst.reg == 13 && pop_slot.dst.displacement == 0x44c0 && pop_slot.dst.width == 8);
    assert(knix_x64_user::decode("\x41\x8f\x85\xc0").length == 0);
    let absolute = knix_x64_user::decode("\x48\xa1\x20\xe2\x04\x40\x00\x50\x00\x00");
    assert(absolute.op == .Move && absolute.intercept && absolute.length == 10 && absolute.src.width == 8);
    assert(absolute.src.location == .Memory && absolute.src.displacement == 0x50004004e220);
    assert(knix_x64_user::decode("\x48\xa1\x20\xe2\x04\x40").length == 0);
    let hinted_return = knix_x64_user::decode("\xf3\xc3");
    assert(hinted_return.flow == .Return && hinted_return.intercept && hinted_return.length == 2);
    assert(knix_x64_user::decode("\xf3").length == 0);
    let insert_reg = knix_x64_user::decode("\x66\x41\x0f\xc4\xc2\x01");
    assert(insert_reg.op == .VectorInsertWord && insert_reg.length == 6 && !insert_reg.intercept);
    assert(insert_reg.dst.reg == 0 && insert_reg.src.reg == 10 && insert_reg.lane == 2);
    let insert_mem = knix_x64_user::decode("\x66\x0f\xc4\x07\xff");
    assert(insert_mem.intercept && insert_mem.src.width == 2 && insert_mem.dst.width == 16 && insert_mem.lane == 14);
    assert(knix_x64_user::decode("\x66\x0f\xc4\x07").length == 0);
    assert(knix_x64_user::decode("\x66\x0f\xc4\xc4\x00").intercept);
    let add_words = knix_x64_user::decode("\x66\x0f\xfd\xc1");
    assert(add_words.op == .VectorAddWords && add_words.length == 4 && !add_words.intercept);
    let max_bytes = knix_x64_user::decode("\x66\x0f\xde\xd8");
    assert(max_bytes.op == .VectorMaxBytes && max_bytes.dst.reg == 3 && !max_bytes.intercept);
    let equal_dwords = knix_x64_user::decode("\x66\x0f\x76\x17");
    assert(equal_dwords.op == .VectorCompareDwords && equal_dwords.intercept && equal_dwords.aligned && equal_dwords.src.width == 16);
    assert(knix_x64_user::decode("\x66\x0f\x75\x17").op == .VectorCompareWords);
    assert(knix_x64_user::decode("\x66\x0f\xc5\xc0\x00").length == 5);
    assert(knix_x64_user::decode("\x66\x0f\xc5\xc0").length == 0);
    assert(knix_x64_user::decode("\x66\x0f\xc5\x00\x00").length == 0);
    assert(knix_x64_user::decode("\xf2\x0f\xc2\xe0\x06").length == 5);
    let shift_stack = knix_x64_user::decode("\x48\xc1\x6c\x24\x10\x0a");
    assert(shift_stack.op == .Shift && shift_stack.intercept && shift_stack.src.value == 10 && shift_stack.length == 6);
    let shift_index = knix_x64_user::decode("\x48\xd3\x6c\xd0\xf8");
    assert(shift_index.op == .Shift && shift_index.dst.scale == 8 && shift_index.src.reg == 1);
    var shift_flags: u64 = 0x8d5;
    assert(knix_x64_user::shift(5, 8, 2, 64, shift_flags) == 2 && shift_flags == 0x8d5);
    assert(knix_x64_user::shift(5, 8, 0x4000, 10, shift_flags) == 16);
    assert(knix_x64_user::shift(4, 1, 0x80, 1, shift_flags) == 0 && (shift_flags & 0x841) == 0x841);
    assert(knix_x64_user::shift(7, 2, 0x8000, 2, shift_flags) == 0xe000);
    assert(knix_x64_user::shift(1, 4, 1, 1, shift_flags) == 0x80000000 && (shift_flags & 0x801) == 0x801);
    let tr_add = knix_x64_user::decode("\x66\x44\x0f\xfe\xc7");
    assert(tr_add.length == 5 && !tr_add.intercept && tr_add.dst.reg == 8);
    let tr_load = knix_x64_user::decode("\x66\x0f\xfe\x02");
    assert(tr_load.op == .VectorAddDwords && tr_load.aligned && tr_load.intercept && tr_load.src.width == 16);
    assert(knix_x64_user::decode("\x66\x0f\x67\x02").length == 0);
    let packed_add = knix_x64_user::decode("\x66\x0f\xd4\xc2");
    assert(packed_add.length == 4 && !packed_add.intercept);
    let memory_add = knix_x64_user::decode("\x66\x0f\xd4\x02");
    assert(memory_add.op == .VectorAddQwords && memory_add.intercept && memory_add.aligned && memory_add.src.width == 16);
    let double_load = knix_x64_user::decode("\xf2\x44\x0f\x10\x01");
    assert(double_load.op == .ScalarFloatMove && double_load.intercept && double_load.dst.reg == 8 && double_load.src.width == 8);
    let leading = knix_x64_user::decode("\xf3\x48\x0f\xbd\xc2");
    assert(leading.op == .CountZeros && leading.intercept && leading.store && leading.dst.width == 8);
    assert(knix_x64_user::decode("\x48\x0f\xa4\xc1").length == 0);
    assert(knix_x64_user::decode("\x48\x0f\xa5\xc4").length == 0);
    let memory_multiplier = knix_x64_user::decode("\x6b\x06\xff");
    assert(memory_multiplier.op == .MultiplyImmediate && memory_multiplier.intercept && memory_multiplier.length == 3);
    assert(memory_multiplier.src.location == .Memory && memory_multiplier.src.reg == 6 && memory_multiplier.dst.width == 4);
    assert(memory_multiplier.immediate == 0xffffffffffffffff);
    let rip_multiplier = knix_x64_user::decode("\x48\x69\x0d\x04\x00\x00\x00\x00\x00\x00\x80");
    assert(rip_multiplier.op == .MultiplyImmediate && rip_multiplier.length == 11 && rip_multiplier.src.rip_relative);
    assert(rip_multiplier.dst.width == 8 && rip_multiplier.immediate == 0xffffffff80000000);
    assert(knix_x64_user::decode("\x6b\x06").length == 0);
    assert(knix_x64_user::decode("\x6b\x26\xff").length == 0);
    assert(!knix_x64_user::decode("\x6b\xc6\xff").intercept);
    let product = knix_x64_user::decode("\x0f\xaf\x03");
    assert(product.length == 3 && product.intercept && product.op == .Multiply && product.src.width == 4);
    var multiply_flags: u64 = 0x202;
    assert(knix_x64_user::evaluate(.Multiply, 4, 0x7fffffff, 2, multiply_flags) == 0xfffffffe);
    assert((multiply_flags & 0x801) == 0x801);
    assert(knix_x64_user::evaluate(.Multiply, 8, 0x8000000000000000, 1, multiply_flags) == 0x8000000000000000);
    assert((multiply_flags & 0x801) == 0);
    assert(knix_x64_user::evaluate(.Multiply, 8, 0x8000000000000000, 0xffffffffffffffff, multiply_flags) == 0x8000000000000000);
    assert((multiply_flags & 0x801) == 0x801);
    let unpack_high = knix_x64_user::decode("\x66\x0f\x6a\xc0");
    assert(unpack_high.length == 4 && !unpack_high.intercept);
    let high_mem = knix_x64_user::decode("\x66\x0f\x6a\x00");
    assert(high_mem.op == .VectorUnpack && high_mem.aligned && high_mem.intercept && high_mem.src.width == 16);
    let mask_double = knix_x64_user::decode("\xf2\x0f\xc2\x0d\xe0\x71\x0a\x00\x06");
    assert(mask_double.op == .ScalarFloatMath && mask_double.src.width == 8 && mask_double.src.rip_relative);
    assert(mask_double.length == 9 && mask_double.immediate == 0xcf2c2);
    assert(knix_x64_user::decode("\xf2\x0f\xc2\x08").length == 0);
    let add_double = knix_x64_user::decode("\x66\x0f\x58\x45\xb0");
    assert(add_double.length == 5 && add_double.src.width == 16 && add_double.op == .VectorFloatMath);
    assert(add_double.intercept && add_double.aligned && add_double.immediate == 0xf258);
    let low_double = knix_x64_user::decode("\x66\x0f\x14\xc0");
    let high_float = knix_x64_user::decode("\x0f\x15\x08");
    assert(low_double.op == .VectorUnpack && low_double.immediate == 0x6c && low_double.length == 4);
    assert(high_float.op == .VectorUnpack && high_float.immediate == 0x6a && high_float.src.width == 16);
    let low_mem = knix_x64_user::decode("\x66\x44\x0f\x61\x4c\x24\x10");
    assert(low_mem.op == .VectorUnpack && low_mem.dst.reg == 9 && low_mem.immediate == 0x61 && low_mem.length == 7);
    assert(knix_x64_user::decode("\xf3\x0f\x5b\xc0").length == 4);
    let packed_equal = knix_x64_user::decode("\x66\x0f\x76\xc0");
    assert(packed_equal.length == 4 && !packed_equal.intercept);
    assert(knix_x64_user::decode("\x66\x0f\x76\x00").intercept);
    assert(knix_x64_user::decode("\x0f\x76\x00").length == 0);
    let packed_min = knix_x64_user::decode("\x66\x0f\xda\x40\x50");
    assert(packed_min.op == .VectorMinBytes && packed_min.intercept && packed_min.aligned && packed_min.src.width == 16);
    let packed_and = knix_x64_user::decode("\x66\x0f\xdb\x00");
    assert(packed_and.op == .VectorAnd && packed_and.intercept && packed_and.src.width == 16);
    assert(knix_x64_user::decode("\xf2\x0f\x70\xc8\x00").length == 5);
    assert(knix_x64_user::decode("\xf2\x0f\x70\x08\x00").length == 0);
    let bit_test = knix_x64_user::decode("\x0f\xba\xe3\x13");
    assert(bit_test.length == 4 && !bit_test.intercept);
    for enc in ["\x48\x0f\xba\xe8\x1f", "\x48\x0f\xba\xf0\x1f", "\x48\x0f\xba\xf8\x1f"] {
        let bit_update = knix_x64_user::decode(enc);
        assert(bit_update.length == 5 && !bit_update.intercept);
    }
    let memory_bit = knix_x64_user::decode("\x0f\xba\x20\x13");
    assert(memory_bit.length == 4 && memory_bit.intercept && memory_bit.op == .BitTest);
    assert(knix_x64_user::decode("\x0f\xba\xe4\x13").length == 0);
    let locked_bit = knix_x64_user::decode("\xf0\x48\x0f\xba\x30\x1f");
    assert(locked_bit.length == 6 && locked_bit.intercept && locked_bit.op == .BitReset);
    assert(knix_x64_user::decode("\xf0\x0f\xba\x20\x13").length == 0);
    assert(knix_x64_user::decode("\xf0\x0f\xba\xe8\x13").length == 0);
    assert(knix_x64_user::decode("\x48\x0f\xba\xf4\x1f").length == 0);
    let locked_or = knix_x64_user::decode("\xf0\x83\x0c\x24\x01");
    assert(locked_or.length == 5 && locked_or.op == .Or && locked_or.intercept);
    assert(knix_x64_user::decode("\xf0\x83\xc8\x01").length == 0);
    let locked_and = knix_x64_user::decode("\xf0\x21\x47\x04");
    assert(locked_and.length == 4 && locked_and.op == .And && locked_and.intercept);
    let locked_dec = knix_x64_user::decode("\xf0\x41\xff\x4e\x08");
    assert(locked_dec.length == 5 && locked_dec.op == .Decrement && locked_dec.intercept);
    assert(knix_x64_user::decode("\xf0\x83\x38\x01").length == 0);
    // Wave O20 x86-64 ISA expansion: wide mul/imul, bswap, popcnt, cmpxchg16b, movbe, crc32
    let mul_mem = knix_x64_user::decode("\x48\xf7\x27");
    assert(mul_mem.length == 3 && mul_mem.op == .WideMultiply && mul_mem.intercept && mul_mem.src.width == 8);
    let imul_mem = knix_x64_user::decode("\x48\xf7\x2f");
    assert(imul_mem.length == 3 && imul_mem.op == .SignedWideMultiply && imul_mem.intercept && imul_mem.src.width == 8);
    let bswap_ok = knix_x64_user::decode("\x48\x0f\xc8");
    assert(bswap_ok.length == 3 && !bswap_ok.intercept);
    assert(knix_x64_user::decode("\x48\x0f\xcc").length == 0); // bswap rsp rejected
    let pop_reg = knix_x64_user::decode("\xf3\x48\x0f\xb8\xc1");
    assert(pop_reg.length == 5 && pop_reg.op == .PopCount && pop_reg.intercept && pop_reg.dst.width == 8);
    let pop_mem = knix_x64_user::decode("\xf3\x0f\xb8\x07");
    assert(pop_mem.length == 4 && pop_mem.op == .PopCount && pop_mem.intercept && pop_mem.src.location == .Memory);
    let cx16 = knix_x64_user::decode("\xf0\x48\x0f\xc7\x0f");
    assert(cx16.length == 5 && cx16.op == .CompareExchange16 && cx16.intercept && cx16.dst.width == 16);
    assert(knix_x64_user::decode("\xf0\x48\x0f\xc7\xc8").length == 0); // register form invalid
    let movbe_ld = knix_x64_user::decode("\x48\x0f\x38\xf0\x07");
    assert(movbe_ld.length == 5 && movbe_ld.op == .MoveBigEndian && movbe_ld.intercept && !movbe_ld.store);
    let movbe_st = knix_x64_user::decode("\x66\x0f\x38\xf1\x07");
    assert(movbe_st.length == 5 && movbe_st.op == .MoveBigEndian && movbe_st.intercept && movbe_st.store && movbe_st.dst.width == 2);
    let crc_q = knix_x64_user::decode("\xf2\x48\x0f\x38\xf1\x07");
    assert(crc_q.length == 6 && crc_q.op == .Crc32 && crc_q.intercept && crc_q.src.width == 8);
    let crc_w = knix_x64_user::decode("\xf2\x66\x0f\x38\xf1\x07");
    assert(crc_w.length == 6 && crc_w.op == .Crc32 && crc_w.intercept && crc_w.src.width == 2);
    let crc_b = knix_x64_user::decode("\xf2\x0f\x38\xf0\xc1");
    assert(crc_b.length == 5 && crc_b.op == .Crc32 && crc_b.intercept && crc_b.src.width == 1);
    let wlo1, whi1, wov1 = knix_x64_user::wide_multiply(8, 0xffffffffffffffff, 0xffffffffffffffff, false);
    assert(wlo1 == 1 && whi1 == 0xfffffffffffffffe && wov1);
    let wlo2, whi2, wov2 = knix_x64_user::wide_multiply(8, 0x8000000000000000, 0xffffffffffffffff, true);
    assert(wlo2 == 0x8000000000000000 && whi2 == 0 && wov2);
    let wlo3, whi3, wov3 = knix_x64_user::wide_multiply(8, 0xfffffffffffffffd, 5, true);
    assert(wlo3 == 0xfffffffffffffff1 && whi3 == 0xffffffffffffffff && !wov3);
    assert(knix_x64_user::byte_swap(0x1122334455667788, 8) == 0x8877665544332211);
    assert(knix_x64_user::byte_swap(0x12345678, 4) == 0x78563412);
    assert(knix_x64_user::byte_swap(0x1234, 2) == 0x3412);
    // Castagnoli CRC32C of "123456789" (init=0xffffffff, final=~crc) == 0xe3069283.
    var crc_acc: u32 = 0xffffffff;
    crc_acc = knix_x64_user::crc32_step(crc_acc, 0x3837363534333231, 8);
    crc_acc = knix_x64_user::crc32_step(crc_acc, 0x39, 1);
    assert((~crc_acc) == 0xe3069283);
    var process = knix_execution::GuestProcess {};
    assert(!knix_execution::finish_process(process, 1));
    assert(knix_execution::start_process(process));
    assert(knix_execution::finish_process(process, 42));
    assert(!knix_execution::finish_process(process, 1));
    assert(!knix_execution::start_process(process));
    assert(process.status == 42);

    let grants = knix_policy::GrantSet { stdout: true };
    assert(knix_policy::permits_stream(grants, 1));
    assert(!knix_policy::permits_stream(grants, 2));
    assert(!knix_policy::permits_stream(grants, 0xffffffffffffffff));
    check_sfi_emitter();
    print("domain and ELF contracts passed");
}

fn check_sfi_emitter() {
    // 1. Verify ModRM memory-to-register rewrites (FS canary, [rsp+disp], XMM [rsp+disp], RIP-relative).
    var out: u8[>..] = [];
    assert(knix_x64_sfi::rewrite_mem_to_reg("\x64\x48\x8b\x04\x25\x28\x00\x00\x00", 11, out));
    assert(out[..] == "\x49\x8b\x03"); // mov rax, [r11]
    out.clear();
    assert(knix_x64_sfi::rewrite_mem_to_reg("\x48\x8b\x44\x24\x20", 10, out));
    assert(out[..] == "\x49\x8b\x02"); // mov rax, [r10]
    out.clear();
    assert(knix_x64_sfi::rewrite_mem_to_reg("\x48\xc7\x44\x24\x10\x2a\x00\x00\x00", 11, out));
    assert(out[..] == "\x49\xc7\x03\x2a\x00\x00\x00"); // mov qword ptr [r11], 42
    out.clear();
    assert(knix_x64_sfi::rewrite_mem_to_reg("\xf3\x44\x0f\x6f\x44\x24\x10", 11, out));
    assert(out[..] == "\xf3\x45\x0f\x6f\x03"); // movdqu xmm8, [r11]
    out.clear();
    assert(knix_x64_sfi::rewrite_mem_to_reg("\x48\x8b\x05\x10\x00\x00\x00", 11, out));
    assert(out[..] == "\x49\x8b\x03"); // mov rax, [r11]

    // 2. Translate a tight read-blocks-style loop:
    //    0: 0f b6 02          movzx eax, byte ptr [rdx]
    //    3: 48 31 c1          xor rcx, rax
    //    6: 48 83 c2 01       add rdx, 1
    //    10: 4c 39 ca         cmp rdx, r9
    //    13: 75 f1            jne -15 (back to 0)
    //    15: 0f 05            syscall
    var code_map = knix_x64_code::CodeMap {};
    let loop_code = "\x0f\xb6\x02\x48\x31\xc1\x48\x83\xc2\x01\x4c\x39\xca\x75\xf1\x0f\x05\x0f\x0b";
    assert(knix_x64_code::index(code_map, 0x401000, loop_code));
    assert(knix_x64_code::seal(code_map));
    var compiled = knix_x64_sfi::BlockResult {};
    knix_x64_sfi::translate_block(code_map, 0x401000, false, compiled);
    assert(compiled.ok && compiled.entries_guest.len == 6 && compiled.traps.len == 1);
    assert(compiled.traps[0].guest_ip == 0x401000 && compiled.traps[0].spilled_reg == knix_x64_sfi::NO_SPILL);
    assert(compiled.patch_offsets.len == 0); // Backward jne resolved directly inside the block!
    // Verify no pushfq (0x9c) was emitted before movzx (RFLAGS dead before xor).
    var saw_pushfq = false;
    for b in compiled.code[..compiled.traps[0].host_offset as i64] {
        if b == 0x9c { saw_pushfq = true; }
    }
    assert(!saw_pushfq);

    // 3. Verify time-slicing emits a counted yield on the backward loop branch and push/pop/ret emit TrapSites.
    knix_x64_sfi::translate_block(code_map, 0x401000, true, compiled);
    assert(compiled.ok && compiled.entries_guest.len == 6);
    // PostgreSQL create_agg_path converts a signed 32-bit field into XMM4.
    // A register-only conversion from RSP must still use the guest stack.
    var conversion = knix_x64_code::CodeMap {};
    assert(knix_x64_code::index(conversion,0x403000,"\xf2\x0f\x2a\x61\x28\xf2\x48\x0f\x2a\xe4\x0f\x05\x0f\x0b"));
    assert(knix_x64_code::seal(conversion));
    knix_x64_sfi::translate_block(conversion,0x403000,true,compiled);
    assert(compiled.ok && compiled.entries_guest.len == 2 && compiled.traps.len == 1);
    assert(compiled.traps[0].guest_ip == 0x403000 && compiled.entries_guest[1] == 0x403005);
    var fn_map = knix_x64_code::CodeMap {};
    // push rbp; mov rbp, rsp; sub rsp, 32; mov rax, [rsp+8]; inc qword ptr [rdi]; leave; ret
    let fn_code = "\x55\x48\x89\xe5\x48\x83\xec\x20\x48\x8b\x44\x24\x08\x48\xff\x07\xc9\xc3";
    assert(knix_x64_code::index(fn_map, 0x402000, fn_code));
    assert(knix_x64_code::seal(fn_map));
    knix_x64_sfi::translate_block(fn_map, 0x402000, false, compiled);
    assert(compiled.ok && compiled.entries_guest.len == 7 && compiled.traps.len == 5);
    // inc qword ptr [rdi] (at 0x40200d) must preserve RFLAGS (pushfq emitted before trap).
    let inc_start = compiled.entries_host[4] as i64;
    let inc_trap = compiled.traps[2].host_offset as i64;
    var inc_has_pushfq = false;
    for b in compiled.code[inc_start..inc_trap] {
        if b == 0x9c { inc_has_pushfq = true; }
    }
    assert(inc_has_pushfq);
}

fn check_timer_descriptors() {
    var timer = knix_timer_descriptors::Timer {};
    let initial = knix_timer_descriptors::ClockStamp { 500, 0 };
    assert(!knix_timer_descriptors::configure(timer, .Monotonic, 100, 10, 20, false, false, initial));
    assert(!knix_timer_descriptors::expire(timer, 109));
    assert(knix_timer_descriptors::expire(timer, 110) && timer.ticks == 1 && timer.notifications == 1);
    assert(!knix_timer_descriptors::expire(timer, 185) && timer.schedule.deadline == 110);
    assert(knix_timer_descriptors::rearm(timer, 185) && timer.ticks == 4 && timer.schedule.deadline == 190);
    knix_timer_descriptors::restore_ticks(timer, 19);
    assert(knix_timer_descriptors::expire(timer, 190) && timer.ticks == 20 && timer.notifications == 3);

    assert(!knix_timer_descriptors::configure(timer, .Realtime, 1000, 2000, 100, true, true, initial));
    assert(!knix_timer_descriptors::check_clock(timer, initial));
    let adjusted = knix_timer_descriptors::ClockStamp { 530, 0 };
    assert(knix_timer_descriptors::check_clock(timer, adjusted) && timer.ticks != 0 && timer.canceled);
    assert(knix_timer_descriptors::configure(timer, .Realtime, 1030, 2500, 0, true, true, adjusted));
    assert(timer.schedule.deadline == 2500 && timer.ticks == 0 && !timer.canceled);
    let resumed = knix_timer_descriptors::ClockStamp { 530, 20 };
    assert(knix_timer_descriptors::check_clock(timer, resumed));
    assert(knix_timer_descriptors::consume_cancellation(timer) && !knix_timer_descriptors::consume_cancellation(timer));
    assert(!knix_timer_descriptors::configure(timer, .Monotonic, 2000, 0, 0, false, false, resumed));
    assert(!knix_timer_descriptors::check_clock(timer, initial) && timer.ticks == 0 && timer.schedule.deadline == -1);
}

fn check_syscall_record() {
    let architecture = knix_linux_audit::AARCH64;
    var record = knix_linux_trace::PtraceSyscallRecord {
        operation: 1, architecture: architecture, instruction: 0x2000, payload: [93, 1, 2, 3, 4, 5, 6],
    };
    var info = knix_linux_trace::SyscallInfo { number: 9 };
    assert(bytes_of([record]).len == 80);
    assert(knix_linux_trace::decode_syscall(79, architecture, record, info) == 0 && info.number == 9);
    assert(knix_linux_trace::decode_syscall(80, knix_linux_audit::X86_64, record, info) == 0 && info.number == 9);
    assert(knix_linux_trace::decode_syscall(80, architecture, record, info) == knix_linux_trace::SYSCALL_ENTRY);
    assert(info.number == 93 && info.instruction == 0x2000 && info.args[0] == 1 && info.args[5] == 6);

    record.operation = 2;
    record.payload[0] = 0xfffffffffffffff2;
    assert(knix_linux_trace::decode_syscall(31, architecture, record, info) == 0 && info.number == 93);
    assert(knix_linux_trace::decode_syscall(32, architecture, record, info) == knix_linux_trace::SYSCALL_EXIT);
    assert(info.value == -14 && info.number == 0 && info.args[5] == 0);
}

fn check_host_file() {
    assert(knix_host_file::file_type(0x81a4) == knix_host_file::REGULAR);
    assert(knix_host_file::file_type(0x1180) == knix_host_file::FIFO);
    assert(knix_host_file::file_type(0xc180) == knix_host_file::SOCKET);
    assert(knix_host_file::file_type(0x2180) == knix_host_file::CHARACTER_DEVICE);

    var calls: i64 = 0;
    let read = fn[calls: i64&](offset: u64, size: u64) -> i64 {
        calls += 1;
        if calls <= 2 {
            assert(offset == 0 && size == 5);
            return if calls == 1 { -4 } else { 2 };
        }
        assert(offset == 2 && size == 3);
        return 3;
    };
    assert(knix_host_file::transfer_all(5, read) && calls == 3);
    let eof = fn(offset: u64, size: u64) -> i64 { return 0; };
    assert(!knix_host_file::transfer_all(5, eof));
}

fn check_tee_deadline() {
    var retry: u32 = 0;
    assert(knix_tee_deadline::timer_ticks(62_500_000, retry) == 3_125_000 && retry == 62_500);
    assert(knix_tee_deadline::timer_ticks(999, retry) == 0 && retry == 0);
    assert(!knix_tee_deadline::deadline_reached(0xffffffffffffffff, 1));
    assert(knix_tee_deadline::deadline_reached(1, 1));
    assert(knix_tee_deadline::deadline_reached(1, 0xffffffffffffffff));
    assert(knix_tee_deadline::finish(1, 2, false) == 0);
    assert(knix_tee_deadline::finish(1, 2, true) == knix_tee_abi::TARGET_DEAD);
    assert(knix_tee_deadline::finish(2, 2, true) == knix_tee_abi::CANCELLED);
}

fn check_tee_caller() {
    var result_index: u32 = 0;
    assert(knix_tee_guest::command_shape(0x100, 0x25, 0, true, result_index) == knix_tee_abi::ACCESS_DENIED);
    assert(knix_tee_guest::command_shape(0x101, 0x2655, 0, true, result_index) == knix_tee_abi::ACCESS_DENIED);
    assert(knix_tee_guest::command_shape(0x101, 0x2655, 0, false, result_index) == 0 && result_index == 3);
}

fn check_tee_fixture_ranges() {
    let table = knix_tee_fixtures::describe_table(0x1000, 0x4000, 0x4048);
    assert(table.count == 3);
    assert(knix_tee_fixtures::describe_table(0x1000, 0x4000, 0x4047).count == 0);
    assert(knix_tee_fixtures::describe_table(0x4000, 0x1000, 0x1048).count == 0);
    assert(knix_tee_fixtures::describe_table(0x1000, 0x4000, 0x3fff).count == 0);

    let image = knix_tee_fixtures::image_range(table, 0, 0x3000);
    assert(image.address == 0x1000 && image.size == 0x3000);
    assert(knix_tee_fixtures::image_range(table, 0, 0x3001).address == 0);
    assert(knix_tee_fixtures::image_range(table, 0xfffffffffffffff0, 0xffffffffffffffff).address == 0);
    assert(knix_tee_fixtures::image_range(table, 0x2000, 0x1fff).address == 0);
    assert(knix_tee_fixtures::image_range(table, 0x2000, 0x2000).address == 0);
}

fn check_tee_page_attributes() {
    assert(knix_tee_abi::page_attributes(0) == 0x10);
    assert(knix_tee_abi::page_attributes(knix_execution::CAN_READ) == 0x90);
    assert(knix_tee_abi::page_attributes(knix_execution::CAN_WRITE) == knix_tee_abi::PRIVATE_WRITABLE);
    assert(knix_tee_abi::PRIVATE_WRITABLE == 0x1b0);
    assert(knix_tee_abi::page_attributes(knix_execution::CAN_EXEC) == 0x210);
    assert(knix_tee_abi::page_attributes(knix_execution::CAN_READ | knix_execution::CAN_EXEC) == 0x290);
}

fn check_directories() {
    var files = knix_resources::VirtualFiles {};
    let root = knix_resources::DirectoryId {};
    let empty, status = knix_resources::resolve_path(files, root, "/./..");
    assert(status == .Found && empty.kind == .Directory && empty.resource == root.value);
    assert(knix_resources::add_file(files, "/tree/sub/one", "1"));
    assert(!knix_resources::add_file(files, "/tree/sub", "conflict"));
    assert(!knix_resources::add_file(files, "/tree/sub/one/child", "conflict"));
    assert(knix_resources::snapshot_count(files) == 1 && knix_resources::snapshot_bytes(files) == "1");
    assert(knix_resources::add_file(files, "/tree/sub/two", "2"));
    assert(knix_resources::add_file(files, "/tree/top", "3"));
    assert(knix_resources::add_file(files, "/treehouse", "4"));
    let tree, found = knix_resources::resolve_path(files, root, "/tree//");
    assert(found == .Found && tree.kind == .Directory);
    let directory = knix_resources::DirectoryId { tree.resource };
    let child, child_name, next = knix_resources::next_entry(files, directory, 2);
    assert(child.kind == .Directory && child_name == "sub");
    let file, file_name, end = knix_resources::next_entry(files, directory, next);
    assert(file.kind == .File && file_name == "top");
    let missing, missing_name, _ = knix_resources::next_entry(files, directory, end);
    assert(missing.resource < 0 && missing_name.len == 0);
    let parent = knix_resources::parent_directory(files, knix_resources::DirectoryId { child.resource });
    assert(parent.value == tree.resource);
}

fn check_signal_queue() {
    var actions = knix_execution::SignalActions {};
    var state = knix_execution::SignalState { blocked: knix_execution::signal_bit(10) };
    assert(knix_execution::enqueue_signal(state, actions, knix_execution::PendingSignal { 10, 1 }));
    assert(knix_execution::enqueue_signal(state, actions, knix_execution::PendingSignal { 10, 2 }));
    assert(knix_execution::enqueue_signal(state, actions, knix_execution::PendingSignal { 33, 3 }));
    assert(knix_execution::enqueue_signal(state, actions, knix_execution::PendingSignal { 32, 4 }));
    assert(knix_execution::enqueue_signal(state, actions, knix_execution::PendingSignal { 32, 5 }));
    assert(knix_execution::take_signal(state, actions).code == 4);
    assert(knix_execution::take_signal(state, actions).code == 5);
    assert(knix_execution::take_signal(state, actions).code == 3);
    assert(knix_execution::take_signal(state, actions).number == 0);
    assert(knix_execution::pending_mask(state) == knix_execution::signal_bit(10));
    state.blocked = 0;
    assert(knix_execution::take_signal(state, actions).code == 1);
    assert(knix_execution::pending_mask(state) == 0);

    let realtime = knix_execution::PendingSignal { knix_execution::REALTIME_FIRST, 0 };
    let standard_slots = (knix_execution::REALTIME_FIRST as i64) - 1;
    for i in knix_execution::PENDING_LIMIT - standard_slots {
        assert(knix_execution::enqueue_signal(state, actions, realtime));
    }
    assert(!knix_execution::enqueue_signal(state, actions, realtime));
    assert(knix_execution::enqueue_signal(state, actions, knix_execution::PendingSignal { 13, 0 }));
    assert(knix_execution::take_signal(state, actions).number == 13);
    let timer_signal = knix_execution::SIG_ALARM as i32;
    let user_record = knix_execution::PendingSignal { number: timer_signal, code: knix_execution::SI_TIMER, sender: 9, uid: 77 };
    assert(knix_execution::enqueue_signal(state, actions, user_record));
    assert(knix_execution::enqueue_signal(state, actions, user_record));
    let first = knix_execution::PendingSignal { number: timer_signal, code: knix_execution::SI_TIMER, sender: 9, posix_timer: true };
    let second = knix_execution::PendingSignal { number: timer_signal, code: knix_execution::SI_TIMER, sender: 10, posix_timer: true };
    assert(knix_execution::enqueue_signal(state, actions, first));
    assert(knix_execution::enqueue_signal(state, actions, second));
    assert(!knix_execution::enqueue_signal(state, actions, realtime));
    assert(knix_execution::extend_timer_pending(state, 9, 3));
    let queued_record = knix_execution::take_signal(state, actions);
    assert(queued_record.sender == 9 && queued_record.uid == 77 && queued_record.status == 0);
    let first_timer = knix_execution::take_signal(state, actions);
    assert(first_timer.sender == 9 && first_timer.status == 3);
    knix_execution::clear_timer_pending(state, 10);
    assert(knix_execution::take_signal(state, actions).number == knix_execution::REALTIME_FIRST);
}

fn check_snp_report() {
    var report: u8[knix_snp_report::REPORT_SIZE] = [0; knix_snp_report::REPORT_SIZE];
    let challenge: u8[knix_snp_report::CHALLENGE_SIZE] = [87; knix_snp_report::CHALLENGE_SIZE];
    put_at(report[..], 0, 3, 4);
    put_at(report[..], 0x34, 1, 4);
    for i in challenge.len { report[knix_snp_report::REPORT_DATA + i] = challenge[i]; }
    assert(!knix_snp_report::matched_report(report[..], challenge[..], 0));
    report[0x2a0] = 1;
    assert(!knix_snp_report::matched_report(report[..], challenge[..], 0));
    report[0x2a0 + 0x48] = 1;
    assert(knix_snp_report::matched_report(report[..], challenge[..], 0));
    assert(!knix_snp_report::matched_report(report[..report.len - 1], challenge[..], 0));
    assert(!knix_snp_report::matched_report(report[..], challenge[..], 1));
    report[0x2a0 + 48] = 1;
    assert(!knix_snp_report::matched_report(report[..], challenge[..], 0));
    report[0x2a0 + 48] = 0;
    report[knix_snp_report::REPORT_DATA] = 0;
    assert(!knix_snp_report::matched_report(report[..], challenge[..], 0));
}

fn check_threads() {
    var group = knix_execution::ThreadGroup {};
    assert(knix_execution::add_thread(group, 0, 800, 0) == 1);
    assert(knix_execution::add_thread(group, 1, 801, 0) == 2);
    assert(knix_execution::add_thread(group, 2, 802, 0) == 3);
    let local = knix_execution::FutexKey { 0x4000, true };
    let shared = knix_execution::FutexKey { 0x4000, false };
    knix_execution::park_futex(group, 2, local, 1, -1);
    knix_execution::park_futex(group, 1, local, 1, 100);
    assert(knix_execution::next_thread(group) == 0);
    assert(knix_execution::wake_futex(group, shared, 1, 1) == 0);
    assert(knix_execution::wake_futex(group, local, 2, 1) == 0);
    assert(knix_execution::wake_futex(group, local, 1, 1) == 1);
    assert(group.entries[2].reply_pending && !group.entries[1].reply_pending);
    assert(knix_execution::requeue_futex(group, local, knix_execution::FutexLocation { local }, 2) == 1);
    let target = knix_execution::FutexKey { process_private: true, address_space_id: 12 };
    assert(knix_execution::requeue_futex(group, local, knix_execution::FutexLocation { target, 4 }, 2) == 1);
    assert(group.entries[1].wait.bitset == 1 && group.entries[1].wait.lease == 4);
    assert(knix_execution::wake_futex(group, local, 1, 1) == 0);
    assert(knix_execution::next_thread(group) == 2);
    knix_execution::expire_futex(group, 99, -110);
    assert(!group.entries[1].reply_pending);
    knix_execution::expire_futex(group, 100, -110);
    assert(group.entries[1].reply_pending && group.entries[1].reply == -110);
    knix_execution::remove_thread(group, 0, 42);
    knix_execution::remove_thread(group, 1, 0);
    knix_execution::remove_thread(group, 2, 17);
    assert(group.active == 0 && group.last_status == 17);
}

fn check_futex_priorities() {
    let first = knix_execution::FutexKey { address: 0x4000, process_private: true };
    let second = knix_execution::FutexKey { address: 0x8000, process_private: true };
    var entries: knix_execution::PriorityThread[5] = [
        knix_execution::PriorityThread { id: 10 },
        knix_execution::PriorityThread { id: 11, owner: 10, base: 20, wait_key: first, wait_order: 3 },
        knix_execution::PriorityThread { id: 12, owner: 11, base: 60, wait_key: second, wait_order: 7 },
        knix_execution::PriorityThread { id: 13, base: 40 },
        knix_execution::PriorityThread { id: 14, owner: 10, base: 50, wait_key: first, wait_order: 1 },
    ];
    assert(knix_execution::priority_cycle(entries[..], 10, 2));
    assert(!knix_execution::priority_cycle(entries[..], 13, 2));
    knix_execution::inherit_priorities(entries[..]);
    assert(entries[0].effective == 60 && entries[1].effective == 60 && entries[3].effective == 40);
    assert(knix_execution::priority_waiter(entries[..], first) == 1);
    entries[2] = knix_execution::PriorityThread {};
    knix_execution::inherit_priorities(entries[..]);
    assert(entries[0].effective == 50 && entries[1].effective == 20);
    entries[4].base = 20;
    knix_execution::inherit_priorities(entries[..]);
    assert(knix_execution::priority_waiter(entries[..], first) == 4);
}

fn check_deadline_inheritance() {
    var group = knix_execution::ThreadGroup {};
    var ranks: knix_execution::PriorityThread[knix_execution::THREAD_LIMIT] =
        [knix_execution::PriorityThread {}; knix_execution::THREAD_LIMIT];
    for slot in 5 { knix_execution::add_thread(group, slot, 0, 0); }
    let first = knix_execution::FutexKey { address: 0x4000, process_private: true };
    let second = knix_execution::FutexKey { address: 0x8000, process_private: true };
    let fast = knix_execution::DeadlineParameters { 2_000, 30_000, 100_000, true, true };
    let slow = knix_execution::DeadlineParameters { 3_000, 80_000, 100_000 };
    let now: i64 = 1_000_000;
    group.entries[1].scheduling = knix_execution::SchedulingParameters { .Fifo, 60 };
    group.entries[2].scheduling = knix_execution::SchedulingParameters { policy: .Deadline, deadline: fast };
    group.entries[3].scheduling = knix_execution::SchedulingParameters { policy: .Deadline, deadline: slow };
    group.entries[4].scheduling = knix_execution::SchedulingParameters { .Fifo, 99 };
    knix_execution::start_deadline(group.entries[2].deadline_position, fast, now);
    knix_execution::start_deadline(group.entries[3].deadline_position, slow, now);
    knix_execution::park_futex(group, 3, first, 0xffffffff, -1, 0, .PriorityLock);
    knix_execution::park_futex(group, 1, first, 0xffffffff, -1, 0, .PriorityLock);
    knix_execution::park_futex(group, 2, second, 0xffffffff, -1, 0, .PriorityLock);
    group.entries[3].wait.pi_owner = group.entries[0].id;
    group.entries[1].wait.pi_owner = group.entries[0].id;
    group.entries[2].wait.pi_owner = group.entries[1].id;

    knix_execution::snapshot_priority(group, ranks[..], now);
    knix_execution::inherit_priorities(ranks[..]);
    assert(ranks[0].deadline_source == 2 && ranks[1].deadline_source == 2);
    assert(knix_execution::priority_waiter(ranks[..], first) == 1);
    var mask: u64 = 0x11;
    let choice = knix_execution::schedule_deadline_threads(group, mask, now, -1, ranks[..]);
    assert(choice.slot == 0 && choice.deadline_ns == now + fast.deadline_ns && mask == 0x10);
    assert(choice.active_bandwidth == 0);
    assert(knix_execution::inherited_deadline_bandwidth(ranks[..]) == knix_execution::deadline_bandwidth(fast));
    assert(!knix_execution::running_deadline_parameters(group.entries[0]).notify_overrun);
    assert(knix_execution::consume_deadline(knix_execution::deadline_job(group.entries[0]), fast.runtime_ns + 500));

    mask = 0x11;
    let next = knix_execution::schedule_deadline_threads(group, mask, now + 3_000, -1, ranks[..]);
    assert(next.slot == 0 && next.deadline_ns == now + fast.deadline_ns + fast.period_ns);
    assert(knix_execution::deadline_job(group.entries[0]).remaining_ns == fast.runtime_ns - 500);
    assert(group.entries[2].deadline_position.remaining_ns == fast.runtime_ns);

    knix_execution::ready_futex(group, 2, -110);
    knix_execution::snapshot_priority(group, ranks[..], now);
    knix_execution::inherit_priorities(ranks[..]);
    assert(knix_execution::priority_waiter(ranks[..], first) == 3 && ranks[1].deadline_source == -1);
    knix_execution::handoff_priority_wait(group, first, group.entries[3].id);
    knix_execution::snapshot_priority(group, ranks[..], now);
    knix_execution::inherit_priorities(ranks[..]);
    mask = 0x1d;
    let released = knix_execution::schedule_deadline_threads(group, mask, now, -1, ranks[..]);
    assert(released.slot == 2 && !knix_execution::has_deadline_job(group.entries[0]) && mask == 0x11);
}

fn check_futex_wake_order() {
    var group = knix_execution::ThreadGroup {};
    let source = knix_execution::FutexKey { address: 0x1000 };
    let target = knix_execution::FutexKey { address: 0x2000 };
    let priorities: i32[3] = [20, 60, 40];
    for priority, slot in priorities {
        knix_execution::add_thread(group, slot, 0, 0);
        group.entries[slot].scheduling = knix_execution::SchedulingParameters { .Fifo, priority };
        knix_execution::park_futex(group, slot, source, 0xffffffff, -1);
    }
    assert(knix_execution::requeue_futex(group, source, knix_execution::FutexLocation { source }, 3) == 3);
    assert(knix_execution::wake_futex(group, source, 0xffffffff, 1) == 1 && group.entries[1].reply_pending);
    assert(knix_execution::requeue_futex(group, source, knix_execution::FutexLocation { target }, 1) == 1);
    assert(knix_execution::wake_futex(group, target, 0xffffffff, 1) == 1 && group.entries[2].reply_pending);
    assert(knix_execution::wake_futex(group, source, 0xffffffff, 1) == 1 && group.entries[0].reply_pending);
}

fn check_scheduling() {
    var queue = knix_execution::RunQueue {};
    var first = knix_execution::RunPosition {};
    var peer = knix_execution::RunPosition {};
    knix_execution::observe_runnable(queue, first, 40, true);
    knix_execution::observe_runnable(queue, peer, 40, true);
    let position = first.ticket;
    knix_execution::observe_runnable(queue, first, 40, true);
    assert(first.ticket == position && knix_execution::runs_before(40, first.ticket, 40, peer.ticket));
    knix_execution::append_runnable(queue, first);
    assert(knix_execution::runs_before(40, peer.ticket, 40, first.ticket));
    knix_execution::observe_runnable(queue, first, 0, false);
    knix_execution::observe_runnable(queue, first, 60, true);
    assert(knix_execution::runs_before(60, first.ticket, 40, peer.ticket));
    knix_execution::observe_runnable(queue, first, 40, true);
    assert(knix_execution::runs_before(40, first.ticket, 40, peer.ticket));

    let slice = knix_execution::REALTIME_QUANTUM_NS;
    assert(!knix_execution::consume_round_robin(first, slice / 2));
    knix_execution::remove_runnable(first);
    knix_execution::observe_runnable(queue, first, 40, true);
    assert(first.remaining_ns == slice / 2 && knix_execution::runs_before(40, peer.ticket, 40, first.ticket));
    assert(knix_execution::consume_round_robin(first, slice / 2) && first.remaining_ns == slice);
}

fn check_fair_scheduling() {
    var group = knix_execution::ThreadGroup {};
    assert(knix_execution::add_thread(group, 0, 0, 0) == 1);
    assert(knix_execution::add_thread(group, 1, 0, 0) == 2);
    let normal = knix_execution::SchedulingParameters { slice_ns: 3_000_000 };
    let batch = knix_execution::SchedulingParameters { policy: .Batch, nice: 5, slice_ns: 3_000_000 };
    let idle = knix_execution::SchedulingParameters { policy: .Idle };
    group.entries[0].scheduling = normal;
    group.entries[1].scheduling = batch;
    var floor: i64 = 0;
    var slices: i64[2] = [0, 0];
    let priority = fn(slot: i64) -> i32 { return 0; };
    for _ in 96 {
        var cohort = knix_execution::FairCohort {};
        knix_execution::collect_fair_threads(group, 3, priority, floor, cohort);
        let eligibility = knix_execution::fair_eligible_until(cohort, floor);
        floor = cohort.minimum_ns;
        let slot, _ = knix_execution::choose_fair_thread(group, eligibility, knix_execution::FairProtection {});
        assert(slot == 0 || slot == 1);
        let entry: knix_execution::GuestThread& = group.entries[slot];
        knix_execution::start_fair(entry.fair_position, entry.scheduling);
        assert(knix_execution::consume_fair(entry.fair_position, entry.scheduling, 3_000_000));
        slices[slot] += 1;
    }
    assert(slices[1] >= 22 && slices[1] <= 26);
    let position: knix_execution::FairPosition& = group.entries[1].fair_position;
    knix_execution::observe_fair(position, floor, false);
    knix_execution::observe_fair(position, position.service_ns + 3_000_000, true);
    assert(position.runnable && position.service_ns > floor && position.remaining_ns == 0);
    let regular_slice = knix_execution::FairProtection { .Other, position.service_ns + 80_000_000 };
    let idle_slice = knix_execution::FairProtection { .Idle, position.service_ns + 80_000_000 };
    assert(!knix_execution::can_preempt_fair(position, batch, regular_slice));
    assert(knix_execution::can_preempt_fair(position, normal, regular_slice));
    assert(knix_execution::can_preempt_fair(position, batch, idle_slice));
    assert(knix_execution::fair_weight(idle) < knix_execution::fair_weight(batch));
    assert(knix_execution::custom_fair_slice(1) == 100_000 && knix_execution::custom_fair_slice(9_000_000_000) == 100_000_000);

    group.entries[0].fair_position = knix_execution::FairPosition { runnable: true };
    group.entries[1].fair_position = knix_execution::FairPosition { runnable: true };
    group.entries[1].scheduling = knix_execution::SchedulingParameters { slice_ns: 500_000 };
    let next, deadline = knix_execution::choose_fair_thread(group, 0, knix_execution::FairProtection {});
    assert(next == 1 && deadline == 500_000);
    knix_execution::start_fair(group.entries[next].fair_position, group.entries[next].scheduling);
    assert(!knix_execution::consume_fair(group.entries[next].fair_position, group.entries[next].scheduling, 499_999));
    assert(knix_execution::consume_fair(group.entries[next].fair_position, group.entries[next].scheduling, 1));

    let reset_batch = knix_execution::SchedulingParameters { policy: .Batch, nice: 5, reset_on_fork: true, slice_ns: 3_000_000 };
    let batch_child = knix_execution::child_scheduling(reset_batch);
    assert(batch_child.policy == .Batch && batch_child.nice == 5 && batch_child.slice_ns == 0 && !batch_child.reset_on_fork);
    let reset_fifo = knix_execution::SchedulingParameters { policy: .Fifo, priority: 40, reset_on_fork: true, nice: 5 };
    let fifo_child = knix_execution::child_scheduling(reset_fifo);
    assert(fifo_child.policy == .Other && fifo_child.priority == 0 && fifo_child.nice == 0 && !fifo_child.reset_on_fork);
}

fn check_deadline_scheduling() {
    let ordinary, ordinary_valid = knix_execution::deadline_parameters(20_000, 50_000, 100_000, false);
    let earlier, earlier_valid = knix_execution::deadline_parameters(70_000, 75_000, 100_000, true);
    let implicit, implicit_valid = knix_execution::deadline_parameters(20_000, 100_000, 0, false);
    let _, bad = knix_execution::deadline_parameters(1023, 100_000, 100_000, false);
    assert(ordinary_valid && earlier_valid && implicit_valid && !bad && implicit.period_ns == 100_000);
    assert(knix_execution::deadline_admitted(earlier, knix_execution::deadline_bandwidth(ordinary)));
    assert(!knix_execution::deadline_admitted(earlier, knix_execution::deadline_bandwidth(earlier)));

    var group = knix_execution::ThreadGroup {};
    knix_execution::add_thread(group, 0, 0, 0);
    knix_execution::add_thread(group, 1, 0, 0);
    knix_execution::add_thread(group, 2, 0, 0);
    group.entries[0].scheduling = knix_execution::SchedulingParameters { policy: .Deadline, deadline: earlier };
    group.entries[1].scheduling = knix_execution::SchedulingParameters { policy: .Deadline, deadline: ordinary };
    var mask: u64 = 7;
    let first = knix_execution::choose_deadline_thread(group, mask, 0, -1);
    assert(first.slot == 1 && first.deadline_ns == 50_000 && mask == 4);
    assert(knix_execution::consume_deadline(group.entries[1].deadline_position, 70_000));
    knix_execution::yield_deadline(group.entries[0].deadline_position);
    mask = 7;
    let blocked = knix_execution::choose_deadline_thread(group, mask, 99_999, 1);
    assert(blocked.slot == -1 && blocked.release_ns == 100_000 && mask == 4);
    mask = 7;
    let next = knix_execution::choose_deadline_thread(group, mask, 100_000, -1);
    assert(next.slot == 0 && next.deadline_ns == 175_000 && next.release_ns == 300_000);
    mask = 6;
    let paid = knix_execution::choose_deadline_thread(group, mask, 300_000, -1);
    assert(paid.slot == 1 && paid.deadline_ns == 350_000 && group.entries[1].deadline_position.remaining_ns == 10_000);
    let job: knix_execution::DeadlinePosition& = group.entries[1].deadline_position;
    knix_execution::revise_deadline(job, earlier);
    assert(job.remaining_ns == 10_000 && job.deadline_ns == 350_000 && job.release_ns == 400_000);
    let smaller, valid = knix_execution::deadline_parameters(10_000, 20_000, 100_000, false);
    assert(valid);
    knix_execution::revise_deadline(job, smaller);
    assert(job.remaining_ns == 0 && job.deadline_ns == 350_000 && job.release_ns == 430_000);
}

fn check_deadline_reclaim() {
    let claimant, claimant_valid = knix_execution::deadline_parameters(20_000, 100_000, 100_000, false, true);
    let peer, peer_valid = knix_execution::deadline_parameters(40_000, 100_000, 100_000, false);
    assert(claimant_valid && peer_valid);
    var group = knix_execution::ThreadGroup {};
    knix_execution::add_thread(group, 0, 0, 0);
    knix_execution::add_thread(group, 1, 0, 0);
    group.entries[0].scheduling = knix_execution::SchedulingParameters { policy: .Deadline, deadline: claimant };
    group.entries[1].scheduling = knix_execution::SchedulingParameters { policy: .Deadline, deadline: peer };
    let own = knix_execution::deadline_bandwidth(claimant);
    let combined = own + knix_execution::deadline_bandwidth(peer);
    var mask: u64 = 3;
    let ready = knix_execution::choose_deadline_thread(group, mask, 0, -1);
    assert(ready.active_bandwidth == combined);
    assert(knix_execution::deadline_charge_rate(peer, combined) == knix_execution::DEADLINE_BANDWIDTH_LIMIT);
    assert(!knix_execution::consume_deadline(group.entries[1].deadline_position, 14_000));
    mask = 1;
    let held = knix_execution::choose_deadline_thread(group, mask, 20_000, 0);
    assert(held.active_bandwidth == combined && held.inactive_at_ns == 35_000);
    mask = 1;
    let released = knix_execution::choose_deadline_thread(group, mask, 35_000, 0);
    assert(released.active_bandwidth == own && released.inactive_at_ns == knix_execution::DEADLINE_CLOCK_LIMIT);
    mask = 3;
    let awake = knix_execution::choose_deadline_thread(group, mask, 37_000, 0);
    assert(awake.active_bandwidth == combined);

    let rate = knix_execution::deadline_charge_rate(claimant, released.active_bandwidth);
    var position = knix_execution::DeadlinePosition { remaining_ns: 20_000 };
    let slice = knix_execution::deadline_slice(position, rate);
    assert(slice >= 94_000 && slice <= 96_000);
    for _ in 17 { assert(!knix_execution::consume_deadline(position, 1, rate)); }
    assert(knix_execution::deadline_slice(position, rate) == slice - 17);
    assert(!knix_execution::consume_deadline(position, slice - 18, rate));
    assert(knix_execution::consume_deadline(position, 1, rate));
    knix_execution::start_deadline(position, claimant, 0);
    position.runnable = true;
    assert(!knix_execution::consume_deadline(position, 1, rate));
    knix_execution::block_deadline(position, claimant);
    knix_execution::observe_deadline(position, claimant, 1, true);
    assert(position.deadline_ns == 100_000 && position.charge_remainder > 0);

    var debt = knix_execution::DeadlinePosition { remaining_ns: -4_000, deadline_ns: 100_000, runnable: true };
    knix_execution::block_deadline(debt, peer);
    assert(!debt.runnable && debt.inactive_at_ns == 110_000);
    let tiny, valid = knix_execution::deadline_parameters(1024, 4_194_304_000, 0, false, true);
    assert(valid && knix_execution::deadline_charge_rate(tiny, 0) > 0);
}

fn check_generated_text() {
    let base = knix_execution::ARENA_START;
    var memory = knix_execution::GuestMemory {};
    var mapped = knix_execution::GuestMemory {};
    var proposed = knix_execution::GuestMemory {};
    var table = knix_resources::DescriptorTable {};
    let allocate: u64[7] = [9,0,12288,0,0x22,0,0];
    let request, ok = knix_pages::plan_change(memory,table,allocate[..],mapped,false,true,false,true);
    assert(ok == 0 && request.range.start == base && knix_execution::private_anonymous(mapped.arena,request.range));
    let stage: u64[7] = [10,base+4096,4096,7,0,0,0];
    let _, denied = knix_pages::plan_change(mapped,table,stage[..],proposed);
    assert(denied == -13);
    let writable, err = knix_pages::plan_change(mapped,table,stage[..],proposed,false,true,false,true);
    assert(err == 0 && writable.permissions == (knix_execution::CAN_READ | knix_execution::CAN_WRITE));
    assert(knix_execution::arena_access(proposed.arena,base+4096,knix_execution::CAN_EXEC) == 0);
    assert(knix_execution::private_anonymous(proposed.arena,request.range));
    var gap = knix_execution::PageArena {};
    var refilled = knix_execution::PageArena {};
    assert(knix_execution::with_page_change(proposed.arena,writable.range,0,true,gap));
    assert(!knix_execution::private_anonymous(gap,request.range));
    assert(knix_execution::with_mapping(gap,writable.range,0,refilled));
    assert(!knix_execution::private_anonymous(refilled,request.range));
    assert(!knix_execution::private_anonymous(refilled,writable.range));
    mapped.arena = refilled;
    let _, forbidden = knix_pages::plan_change(mapped,table,stage[..],proposed,false,true,false,true);
    assert(forbidden == -13);
    let direct: u64[7] = [9,0,4096,7,0x22,0,0];
    let _, unsafe_map = knix_pages::plan_change(memory,table,direct[..],proposed,false,true,false,true);
    assert(unsafe_map == -13);

    var code = knix_x64_code::CodeMap {};
    assert(knix_x64_code::index_generated(code,base,"\x00\x00\xb8\x2a\x00\x00\x00\xc3"));
    assert(knix_x64_code::pending_at(code,base+2));
    assert(knix_x64_code::prepare_block(code,base+2) == 6);
    assert(!knix_x64_code::permits_entry(code,base+3));
    var empty = knix_x64_code::CodeMap {};
    knix_x64_code::replace(code,request.range,empty);
    assert(!knix_x64_code::permits_entry(code,base+2));
}

fn check_page_arena() {
    check_generated_text();
    var empty = knix_execution::PageArena {};
    let read = knix_execution::CAN_READ;
    let write = knix_execution::CAN_WRITE;
    let base = knix_execution::ARENA_START;
    let range = knix_execution::next_range(empty, 0, 8193);
    assert(range.start == base && range.limit == base + 12288);
    var mapping = knix_execution::PageArena {};
    assert(!knix_execution::with_mapping(empty, range, write | knix_execution::CAN_EXEC, mapping));
    assert(knix_execution::with_mapping(empty, range, read | write, mapping));
    assert(knix_execution::arena_access(mapping, base, read) == 12288);

    let middle = knix_execution::arena_range(base + 4096, 4096);
    var protected = knix_execution::PageArena {};
    assert(knix_execution::with_page_change(mapping, middle, read, false, protected));
    assert(protected.regions.len == 3);
    assert(knix_execution::arena_access(protected, base, read) == 12288);
    assert(knix_execution::arena_access(protected, base, write) == 4096);

    var split = knix_execution::PageArena {};
    assert(knix_execution::with_page_change(protected, middle, 0, true, split));
    assert(split.regions.len == 2);
    assert(knix_execution::arena_access(split, base, read) == 4096);
    let hole = knix_execution::next_range(split, 0, 4096);
    assert(hole.start == middle.start && hole.limit == middle.limit);
    var restored = knix_execution::PageArena {};
    assert(knix_execution::with_mapping(split, hole, read | write, restored));
    assert(restored.regions.len == 1);
    assert(knix_execution::arena_access(restored, base, write) == 12288);
    assert(knix_execution::arena_range(0xffffffffffffffff, 4096).limit == 0);

    var memory = knix_execution::GuestMemory {};
    let image_base = knix_execution::GuestAddress { 0x400000 };
    assert(knix_execution::add_segment(memory.image, knix_execution::LoadSegment {
        image_base, 12288, 0, 4096, read | write
    }));
    let sealed = knix_execution::seal_image(memory, image_base.value + 4096, 4096);
    assert(sealed.start == image_base.value + 4096 && sealed.limit == image_base.value + 8192);
    assert(knix_execution::accessible(memory, image_base, read) == 12288);
    assert(knix_execution::accessible(memory, image_base, write) == 4096);
    assert(knix_execution::accessible(memory, knix_execution::GuestAddress { sealed.start }, write) == 0);
    assert(knix_execution::seal_image(memory, sealed.start, 4096).limit == sealed.limit);
    assert(memory.readonly_image.len == 1);

    memory.arena = mapping;
    assert(knix_execution::with_mapping(empty, middle, 0, memory.file_holes));
    assert(knix_execution::accessible(memory, knix_execution::GuestAddress { base }, read) == 4096);
    assert(knix_execution::accessible(memory, knix_execution::GuestAddress { middle.start }, read) == 0);
    assert(knix_execution::accessible(memory, knix_execution::GuestAddress { middle.start-1 }, read) == 1);
    assert(knix_execution::accessible(memory, knix_execution::GuestAddress { middle.limit-1 }, read) == 0);
    assert(knix_execution::accessible(memory, knix_execution::GuestAddress { middle.limit }, read) == 4096);
    assert(knix_execution::arena_access(split, middle.start, 0) == 0);
    assert(knix_execution::page_permissions(split, middle.limit-1) == 0);
    assert(knix_execution::page_permissions(split, middle.limit) == (read | write));
    assert(knix_execution::page_permissions(split, range.limit) == 0);
    assert(knix_execution::file_page_missing(memory, middle.start, read));
    assert(!knix_execution::file_page_missing(memory, middle.start, knix_execution::CAN_EXEC));
}

fn check_parked_code() {
    // Windows fork() must always have enough parked budget for a max-sized process image + arena + stack.
    assert(knix_windows_address_spaces::MAX_PARKED_BYTES >=
           knix_execution::MAX_MAPPED_BYTES + knix_execution::MAX_ARENA_BYTES + knix_execution::STACK_SIZE);
    var pool = slice_pool<u8> {};
    var code = knix_x64_code::CodeMap {};
    let base: u64 = 0x40000000;
    for example in 3 {
        var space = knix_windows_address_spaces::AddressSpace {};
        knix_x64_code::reset(code);
        assert(knix_x64_code::index(code, base + 7, "\x0f\x05\xc3"));
        if example != 2 { assert(knix_x64_code::index(code, base + 4096, "\x90\xc3")); }
        assert(knix_x64_code::seal(code, false));
        let stored: u64 = if example == 1 { 300 } else { 100 };
        space.pages.spans.push(knix_windows_space::CommittedSpan { base, 4096, knix_execution::CAN_READ, stored });
        let equal = fn(address: u64, bytes: const u8[:]) -> bool {
            return address == 107 && bytes == "\x0f\x05\xc3";
        };
        knix_windows_address_spaces::save_code_with(space, code, pool, equal);
        assert(space.original.size == (if example == 0 { 2 } else if example == 1 { 5 } else { 0 }));
        assert(space.text_prefix == (if example == 1 { 0 } else { 107 }));
        knix_x64_code::reset(code);
        assert(knix_x64_code::index(code, base, "\xc3"));
        let read = fn(address: u64, bytes: u8[:]) {
            assert(address == 107 && bytes.len == 3);
            bytes[0] = 15;
            bytes[1] = 5;
            bytes[2] = 195;
        };
        knix_windows_address_spaces::restore_code_with(space, code, pool, read);
        assert(space.text_prefix == 0 && code.decoded.len == 0 && code.prepared.len == 0);
        assert(knix_x64_code::instruction_at(code, base + 7).flow == knix_x64_user::Flow.Syscall);
        if example != 2 {
            assert(code.original[..] == "\x0f\x05\xc3\x90\xc3");
            assert(knix_x64_code::instruction_at(code, base + 4097).flow == knix_x64_user::Flow.Return);
        } else { assert(code.original[..] == "\x0f\x05\xc3"); }
    }
}

fn check_parked_images() {
    let mib: u64 = 1024 * 1024;
    let read = knix_execution::CAN_READ;
    let write = read | knix_execution::CAN_WRITE;
    let address: u64 = 0x40000000;
    let bytes = 320 * mib;
    let budget = 1024 * mib;
    let copy = fn(source: u64, _size: u64) -> u64 { return source + 1; };
    let equal = fn(saved: u64, source: u64, _size: u64) -> bool { return saved == source + 1; };
    var images = knix_windows_space::ImagePool {};
    var first = knix_windows_space::Snapshot {};
    first.spans.push(knix_windows_space::CommittedSpan { address, bytes, read, 0 });
    first.spans.push(knix_windows_space::CommittedSpan { address + bytes, 3 * mib, write, 0 });
    first.spans.push(knix_windows_space::CommittedSpan { knix_execution::ARENA_START, 80 * mib, read, 0 });
    var second = first;
    var other = first;
    var retry = first;
    assert(knix_windows_space::plan_snapshot(first, images, budget, 600 * mib, equal, copy));
    assert(images.bytes == bytes && first.size == 83 * mib);
    assert(knix_windows_space::snapshot_offset(first, address) < 0);
    assert(knix_windows_space::snapshot_offset(first, address + bytes + 3) == 3);
    assert(knix_windows_space::snapshot_offset(first, knix_execution::ARENA_START) == (3 * mib) as i64);
    assert(knix_windows_space::plan_snapshot(second, images, budget - first.size, 600 * mib, equal, copy));
    assert(images.bytes == bytes && second.size == first.size);
    assert(first.spans[0].immutable != 0 && first.spans[0].immutable == second.spans[0].immutable);
    other.spans[0].address += 4096;
    assert(knix_windows_space::plan_snapshot(other, images, budget - 2 * first.size, 0, equal, copy));
    assert(images.bytes == 2 * bytes && other.spans[0].immutable != first.spans[0].immutable);
    assert(!knix_windows_space::plan_snapshot(retry, images, images.bytes, 0, equal, copy));
    assert(!knix_windows_space::release_image(images, retry.spans[0].immutable));
    assert(!knix_windows_space::release_image(images, second.spans[0].immutable));
    assert(knix_windows_space::release_image(images, first.spans[0].immutable));
    assert(images.bytes == bytes && knix_windows_space::release_image(images, other.spans[0].immutable));
    assert(images.bytes == 0);
}

fn check_packed_code_marks() {
    let base = knix_execution::ARENA_START;
    let next = base + 4096;
    let first_page = knix_execution::PageRange { base, next };
    let second_page = knix_execution::PageRange { next, next + 4096 };
    let empty = knix_x64_code::CodeMap {};
    // Cover every alignment of both boundaries, including truncation in
    // the middle of a byte and a deferred region added after a short one.
    for prefix in 1..5 {
        for tail in 1..9 {
            var code = knix_x64_code::CodeMap {};
            var other = knix_x64_code::CodeMap {};
            let returns = "\xc3\xc3\xc3\xc3\xc3\xc3\xc3\xc3";
            assert(knix_x64_code::index(code, base, returns[..prefix]));
            assert(knix_x64_code::seal(code, false));
            assert(knix_x64_code::index(other, next, returns[..tail]));
            assert(knix_x64_code::seal(other, false));
            for i in tail { knix_x64_code::set_mark(other, i, (i % 4) as u8); }
            knix_x64_code::replace(code, second_page, other);
            assert(code.prepared.len == 0 && code.marks.len == (prefix + tail + 3) / 4);
            for i in prefix {
                assert(knix_x64_code::mark_offset(code, i) == knix_x64_user::TRAP);
            }
            for i in tail { assert(knix_x64_code::mark_at(code, next + (i as u64)) == (i % 4) as u8); }
            knix_x64_code::replace(code, first_page, empty);
            for i in tail { assert(knix_x64_code::mark_offset(code, i) == (i % 4) as u8); }
            assert(knix_x64_code::index(code, base, "\x90\x75\xfd\xc3\x0f\xb9\xc0"));
            for i in 7 { assert(knix_x64_code::pending_at(code, base + (i as u64))); }
            for i in tail { assert(knix_x64_code::mark_offset(code, i) == (i % 4) as u8); }
            assert(knix_x64_code::prepare_block(code, base) == 4);
            assert(knix_x64_code::trap_backward_branches(code, knix_x64_code::region_at(code, base)));
            knix_x64_code::invalidate_decoded(code);
            let branch = knix_x64_code::instruction_at(code, base + 1);
            assert(branch.intercept && branch.condition == 5 && branch.displacement == -3);
            assert(!knix_x64_code::permits_entry(code, base + 2));
            assert(knix_x64_code::restore_direct_branch(code, base + 1, branch));
            assert(code.prepared.len == 0 && !knix_x64_code::instruction_at(code, base + 1).intercept);
        }
    }
}

fn check_executable_region_replacement() {
    let base = knix_execution::ARENA_START;
    let removed = knix_execution::arena_range(base + 4096, 4096);
    let later = base + 8192;
    var code = knix_x64_code::CodeMap {};
    assert(knix_x64_code::index(code, base, "\xc3"));
    assert(knix_x64_code::index(code, removed.start, "\x90\xc3"));
    assert(knix_x64_code::index(code, later, "\x0f\x05\xc3"));
    assert(knix_x64_code::seal(code));
    let partial = knix_execution::PageRange { removed.start + 1, removed.limit };
    assert(knix_x64_code::count_after_removal(code, partial) < 0);
    let empty = knix_x64_code::CodeMap {};
    knix_x64_code::replace(code, removed, empty);
    assert(knix_x64_code::mark_at(code, removed.start) == 0);
    let retained = knix_x64_code::region_at(code, later);
    assert(retained.offset == 1 && code.prepared[1] == 0x0f && code.prepared[2] == 0x0b);
    assert(knix_x64_code::instruction_at(code, later).flow == knix_x64_user::Flow.Syscall);
}

fn check_deferred_code() {
    // Different instructions at colliding cache keys must still decode exactly.
    var sparse = knix_x64_code::CodeMap {};
    let stride = knix_x64_code::CACHE_SLOTS;
    let start = knix_execution::ARENA_START;
    var text: u8[>..] = [];
    text.append("\x75\x02\x0f\xb9\xc0");
    text.resize(stride, 0);
    assert(knix_x64_code::index(sparse, start, text[..]));
    assert(knix_x64_code::seal(sparse));
    assert(sparse.decoded_slot.len < stride);
    assert(knix_x64_code::prepare_block(sparse, start) == 2);
    var extra = knix_x64_code::CodeMap {};
    let second = start + (stride as u64);
    assert(knix_x64_code::index(extra, second, "\x74\x01\x0f\xb9\xc0"));
    assert(knix_x64_code::seal(extra));
    assert(knix_x64_code::prepare_block(extra, second) == 2);
    knix_x64_code::replace(sparse, knix_execution::PageRange { second, second + 4096 }, extra);
    assert(sparse.decoded_slot.len == 1 && sparse.decoded.len == 1);
    assert(knix_x64_code::instruction_at(sparse, start).condition == 5);
    assert(knix_x64_code::instruction_at(sparse, second).condition == 4);
    knix_x64_code::reset(extra);
    knix_x64_code::replace(sparse, knix_execution::PageRange { start, second }, extra);
    assert(knix_x64_code::instruction_at(sparse, start).length == 0);
    assert(knix_x64_code::instruction_at(sparse, second).condition == 4);

    let base = knix_execution::ARENA_START;
    var code = knix_x64_code::CodeMap {};
    // MOV, then a conditional jump into the MOV immediate, then an unsupported encoding.
    assert(knix_x64_code::index(code, base, "\xb8\x01\x00\x00\x00\x75\xfc\x0f\xb9\xc0"));
    assert(knix_x64_code::seal(code));
    assert(knix_x64_code::pending_at(code, base) && code.prepared[0] == 0xcc);
    assert(knix_x64_code::prepare_block(code, base) == 7);
    assert(!knix_x64_code::permits_entry(code, base + 3));
    let branch = knix_x64_code::instruction_at(code, base + 5);
    assert(branch.intercept && branch.condition == 5 && branch.displacement == -4);
    assert(!knix_x64_code::restore_direct_branch(code, base + 5, branch));
    assert(knix_x64_code::prepare_block(code, base + 7) == 0);
    let original, length = knix_x64_code::original_window(code, base + 5, 2);
    assert(original == "\x75\xfc" && length == 2 && code.prepared[5] == 0x0f);

    var tail = knix_x64_code::CodeMap {};
    assert(knix_x64_code::index(tail, base, "\x0f\xb9\xc0\x90"));
    assert(knix_x64_code::seal(tail));
    assert(knix_x64_code::prepare_block(tail, base + 3) == 0 && tail.prepared[3] == 0xcc);

    var loop_code = knix_x64_code::CodeMap {};
    assert(knix_x64_code::index(loop_code, base, "\x90\x75\xfd\x0f\xb9\xc0"));
    assert(knix_x64_code::seal(loop_code));
    assert(knix_x64_code::prepare_block(loop_code, base) == 3);
    assert(knix_x64_code::mark_at(loop_code, base + 1) == knix_x64_user::INSTRUCTION && loop_code.prepared[1..3] == "\x75\xfd");
    assert(knix_x64_code::pending_at(loop_code, base + 3) && loop_code.prepared[3] == 0xcc);
    let loop_region = knix_x64_code::region_at(loop_code, base);
    assert(knix_x64_code::trap_backward_branches(loop_code, loop_region));
    loop_code.time_slicing = true;
    let loop_branch = knix_x64_code::instruction_at(loop_code, base + 1);
    assert(loop_branch.intercept && loop_code.prepared[1..3] == "\x0f\x0b");
    assert(!knix_x64_code::restore_direct_branch(loop_code, base + 1, loop_branch));

    var forward = knix_x64_code::CodeMap {};
    assert(knix_x64_code::index(forward, base, "\x75\x01\xc3\xc3\x0f\xb9\xc0") && knix_x64_code::seal(forward));
    assert(knix_x64_code::prepare_block(forward, base) == 3);
    let deferred_branch = knix_x64_code::instruction_at(forward, base);
    assert(deferred_branch.intercept && !knix_x64_code::restore_direct_branch(forward, base, deferred_branch));
    assert(knix_x64_code::prepare_block(forward, base + 3) == 1);
    assert(knix_x64_code::restore_direct_branch(forward, base, deferred_branch));
    assert(forward.prepared[..2] == "\x75\x01" && !knix_x64_code::instruction_at(forward, base).intercept);

    // A real entry can follow an odd amount of zero padding after a return.
    var aligned = knix_x64_code::CodeMap {};
    assert(knix_x64_code::index(aligned, base, "\xc3\x00\x00\x00\xb8\x2a\x00\x00\x00\xc3"));
    assert(knix_x64_code::seal(aligned) && knix_x64_code::pending_at(aligned, base + 4));
    assert(knix_x64_code::prepare_block(aligned, base + 4) == 6);
    assert(aligned.prepared[4..9] == "\xb8\x2a\x00\x00\x00");
}

fn check_input_snapshot() {
    var files = knix_resources::VirtualFiles {};
    assert(knix_resources::add_file(files, "/input", "path"));
    let allowance = knix_resources::remaining_bytes(files);
    assert(knix_resources::add_runtime_file(files, "/proc/self/mountinfo", "guest mounts"));
    assert(!knix_resources::add_runtime_file(files, "/input", "collision"));
    let mountinfo = knix_resources::find_file(files, "/proc/self/mountinfo");
    assert(mountinfo.value >= 0 && knix_resources::file_bytes(files, mountinfo, 0, 12) == "guest mounts");
    assert(!knix_resources::update_runtime_file(files, knix_resources::FileId { 0 }, "x"));
    assert(knix_resources::add_runtime_file(files, "/proc/self/status", "next"));
    assert(knix_resources::update_runtime_file(files, mountinfo, "a"));
    assert(!knix_resources::update_runtime_file(files, mountinfo, "over capacity"));
    assert(knix_resources::update_runtime_file(files, mountinfo, "guest mounts"));
    let status_file = knix_resources::find_file(files, "/proc/self/status");
    assert(knix_resources::file_bytes(files, status_file, 0, 4) == "next");
    assert(knix_resources::snapshot_bytes(files) == "path" && knix_resources::remaining_bytes(files) == allowance);
    var packet: u8[>..] = [];
    var restored = knix_resources::VirtualFiles {};
    var input_size: i64 = 0;
    knix_file_snapshots::pack(files, "stdin", true, packet);
    assert(knix_file_snapshots::unpack(packet[..], restored, input_size) && input_size == 5);
    let start = knix_file_snapshots::RECORD_BYTES;
    assert(packet[start..start + input_size] == "stdin" && knix_resources::snapshot_count(restored) == 1);
    assert(knix_resources::file_bytes(restored, knix_resources::FileId { 0 }, 0, 4) == "path");
    assert(knix_resources::find_file(restored, "/proc/self/mountinfo").value < 0);
    var empty = knix_resources::VirtualFiles {};
    assert(!knix_file_snapshots::unpack(packet[..start + 4], empty, input_size));

    knix_file_snapshots::pack(empty, "", false, packet);
    assert(knix_file_snapshots::unpack(packet[..], empty, input_size) && input_size == -1);
    knix_file_snapshots::pack(empty, "", true, packet);
    assert(knix_file_snapshots::unpack(packet[..], empty, input_size) && input_size == 0);
    packet.append("\0\0\0\0\0\0\0\0");
    assert(!knix_file_snapshots::unpack(packet[..], empty, input_size));
}

fn check_descriptors() {
    var table = knix_resources::DescriptorTable {};
    let original = knix_resources::GuestFd { 0 };
    let duplicate = knix_resources::GuestFd { 1 };
    assert(knix_resources::open_resource(table, knix_resources::ResourceKind.File, 7) == 0);
    assert(knix_resources::duplicate(table, original) == duplicate.value);
    assert(knix_resources::seek(table, duplicate, 21));
    let shared, valid = knix_resources::describe(table, original);
    assert(valid && shared.resource == 7 && shared.offset == 21 && shared.references == 2);
    assert(knix_resources::close_descriptor(table, original));
    assert(!knix_resources::close_descriptor(table, original));
    let remaining, still_valid = knix_resources::describe(table, duplicate);
    assert(still_valid && remaining.offset == 21 && remaining.references == 1);
    assert(knix_resources::close_descriptor(table, duplicate));
    assert(knix_resources::open_resource(table, knix_resources::ResourceKind.File, 8) == 0);
    let reused, reopened = knix_resources::describe(table, original);
    assert(reopened && reused.resource == 8 && reused.offset == 0 && reused.references == 1);
    for i in 63 { assert(knix_resources::duplicate(table, original) == i + 1); }
    assert(knix_resources::duplicate(table, original) == knix_resources::TABLE_FULL);
    assert(knix_resources::duplicate(table, knix_resources::GuestFd { 64 }) == knix_resources::INVALID_FD);
    table.allocation_limit = 128;
    assert(knix_resources::duplicate(table, original) == 64);
}

fn check_file_locks() {
    var table = knix_file_locks::FileLockTable {};
    let key = knix_file_locks::LockFileKey { kind: .File, id: 42 };
    // Range resolution: SEEK_SET, SEEK_CUR, SEEK_END, negative length, to-EOF.
    let s0, e0, r0 = knix_file_locks::resolve_range(0, 10, 20, 5, 100);
    assert(r0 == 0 && s0 == 10 && e0 == 29);
    let s1, e1, r1 = knix_file_locks::resolve_range(1, 0, 0, 15, 100);
    assert(r1 == 0 && s1 == 15 && e1 == knix_file_locks::I64_MAX);
    let s2, e2, r2 = knix_file_locks::resolve_range(2, 0, -10, 0, 50);
    assert(r2 == 0 && s2 == 40 && e2 == 49);
    let _, _, rbad = knix_file_locks::resolve_range(0, -5, 10, 0, 50);
    assert(rbad == knix_file_locks::ERR_INVAL);

    // POSIX split, conflict reporting, and coalescing.
    assert(knix_file_locks::set_record_lock(table, key, false, 10, 1, true, false, false, 0, 99) == 0);
    assert(knix_file_locks::set_record_lock(table, key, false, 10, 1, false, true, false, 30, 59) == 0);
    let q_gap, qg = knix_file_locks::get_record_lock(table, key, false, 11, 2,
        knix_file_locks::LockSpec { lock_type: knix_file_locks::F_RDLCK, whence: 0, start: 35, length: 20 }, 0, 100);
    assert(qg == 0 && q_gap.lock_type == knix_file_locks::F_UNLCK);
    let q_left, ql = knix_file_locks::get_record_lock(table, key, false, 11, 2,
        knix_file_locks::LockSpec { lock_type: knix_file_locks::F_WRLCK, whence: 0, start: 10, length: 30 }, 0, 100);
    assert(ql == 0 && q_left.lock_type == knix_file_locks::F_WRLCK && q_left.start == 0 && q_left.length == 30 && q_left.pid == 10);
    assert(knix_file_locks::set_record_lock(table, key, false, 11, 2, false, false, false, 5, 10) == knix_file_locks::ERR_AGAIN);
    assert(knix_file_locks::set_record_lock(table, key, false, 11, 2, false, false, true, 5, 10) == knix_file_locks::WAIT);
    assert(knix_file_locks::set_record_lock(table, key, false, 10, 1, true, false, false, 20, 69) == 0);
    let q_merged, qm = knix_file_locks::get_record_lock(table, key, false, 11, 2,
        knix_file_locks::LockSpec { lock_type: knix_file_locks::F_WRLCK, whence: 0, start: 0, length: 100 }, 0, 100);
    assert(qm == 0 && q_merged.start == 0 && q_merged.length == 100 && q_merged.pid == 10);

    // Deadlock detection: pid 10 holds [0..99], pid 11 holds [200..200], pid 10 waits on [200..200], pid 11 waits on [0..0].
    assert(knix_file_locks::set_record_lock(table, key, false, 11, 2, true, false, false, 200, 200) == 0);
    let w10 = knix_file_locks::LockWait { active: true, ofd: false, exclusive: true, key: key, owner_pid: 10, start: 200, end: 200 };
    let w11 = knix_file_locks::LockWait { active: true, ofd: false, exclusive: true, key: key, owner_pid: 11, start: 0, end: 0 };
    let waits: knix_file_locks::LockWait[1] = [w10];
    assert(knix_file_locks::detect_deadlock(table, waits[..], w11));
    knix_file_locks::release_posix_file(table, key, 10);
    assert(!knix_file_locks::detect_deadlock(table, waits[..], w11));
    assert(knix_file_locks::can_acquire_wait(table, w11));

    // OFD vs POSIX conflict and l_pid == -1.
    knix_file_locks::release_posix_process(table, 11);
    assert(knix_file_locks::set_record_lock(table, key, true, 10, 100, true, false, false, 0, 49) == 0);
    let q_ofd, qo = knix_file_locks::get_record_lock(table, key, true, 10, 101,
        knix_file_locks::LockSpec { lock_type: knix_file_locks::F_RDLCK, whence: 0, start: 5, length: 5 }, 0, 100);
    assert(qo == 0 && q_ofd.lock_type == knix_file_locks::F_WRLCK && q_ofd.pid == -1);
    assert(knix_file_locks::set_record_lock(table, key, false, 10, 101, false, false, false, 5, 5) == knix_file_locks::ERR_AGAIN);
    knix_file_locks::release_description(table, 100);
    assert(knix_file_locks::set_record_lock(table, key, true, 10, 101, true, false, false, 0, 49) == 0);

    // Blocking flock and upgrade release.
    assert(knix_file_locks::flock_apply(table, key, 200, knix_file_locks::LOCK_EX) == 0);
    assert(knix_file_locks::flock_apply(table, key, 201, knix_file_locks::LOCK_EX | knix_file_locks::LOCK_NB) == knix_file_locks::ERR_AGAIN);
    assert(knix_file_locks::flock_apply(table, key, 201, knix_file_locks::LOCK_EX) == knix_file_locks::WAIT);
    let fw = knix_file_locks::LockWait { active: true, is_flock: true, exclusive: true, key: key, desc_id: 201 };
    assert(!knix_file_locks::can_acquire_wait(table, fw));
    assert(knix_file_locks::flock_apply(table, key, 200, knix_file_locks::LOCK_UN) == 0);
    assert(knix_file_locks::can_acquire_wait(table, fw));
    assert(knix_file_locks::try_acquire_wait(table, fw) == 0);
}

fn check_dynamic_quotas() {
    var grant = knix_limit_calls::SchedulingGrant {};
    assert(knix_limit_calls::arena_bytes(grant) == knix_execution::DEFAULT_ARENA_BYTES);
    assert(knix_limit_calls::fd_limit(grant) == knix_resources::DEFAULT_FD_LIMIT);
    assert(knix_limit_calls::process_limit(grant) == knix_execution::DEFAULT_PROCESS_LIMIT);
    assert(knix_limit_calls::grant_option(grant, "--mem-limit", "192"));
    assert(knix_limit_calls::grant_option(grant, "--max-fds", "160"));
    assert(knix_limit_calls::grant_option(grant, "--max-procs", "12"));
    assert(knix_limit_calls::timeout_ms(grant, 5000) == 5000);
    assert(knix_limit_calls::output_bytes(grant) == 4 * 1024 * 1024);
    assert(knix_limit_calls::grant_option(grant, "--timeout", "15000"));
    assert(knix_limit_calls::grant_option(grant, "--output-limit", "16"));
    assert(!knix_limit_calls::grant_option(grant, "--timeout", "50"));
    assert(!knix_limit_calls::grant_option(grant, "--timeout", "259290001"));
    assert(!knix_limit_calls::grant_option(grant, "--output-limit", "0"));
    assert(!knix_limit_calls::grant_option(grant, "--output-limit", "128"));
    assert(knix_limit_calls::timeout_ms(grant, 5000) == 15000);
    assert(knix_limit_calls::grant_option(grant, "--timeout", "259290000"));
    assert(knix_limit_calls::timeout_ms(grant, 5000) == 259290000);
    grant.unbounded_timeout = true;
    assert(knix_limit_calls::timeout_ms(grant, 5000) == 0);
    grant.unbounded_timeout = false;
    assert(knix_limit_calls::output_bytes(grant) == 16 * 1024 * 1024);
    assert(knix_limit_calls::valid_env_entry("FOO=bar"));
    assert(knix_limit_calls::valid_env_entry("EMPTY="));
    assert(!knix_limit_calls::valid_env_entry("=bad"));
    assert(!knix_limit_calls::valid_env_entry("NOEQUALS"));
    let sample_env: const u8[:][2] = ["PATH=/usr/bin", "TERM=vt100"];
    assert(knix_limit_calls::has_env_key(sample_env[..], "TERM="));
    assert(!knix_limit_calls::has_env_key(sample_env[..], "HOME="));
    assert(!knix_limit_calls::grant_option(grant, "--mem-limit", "0"));
    assert(!knix_limit_calls::grant_option(grant, "--mem-limit", "2048"));
    assert(!knix_limit_calls::grant_option(grant, "--max-fds", "4"));
    assert(!knix_limit_calls::grant_option(grant, "--max-fds", "512"));
    assert(!knix_limit_calls::grant_option(grant, "--max-procs", "0"));
    assert(!knix_limit_calls::grant_option(grant, "--max-procs", "65"));
    grant.nice = 25;
    grant.realtime = 50;
    grant.deadline = true;
    let packed = knix_limit_calls::pack_grant(grant);
    let restored, valid = knix_limit_calls::unpack_grant(packed);
    assert(valid && restored.nice == 25 && restored.realtime == 50 && restored.deadline &&
           restored.mem_limit_mb == 192 && restored.max_fds == 160 && restored.max_procs == 12);
    let max_grant = knix_limit_calls::SchedulingGrant { nice: 40, realtime: 99, deadline: true, mem_limit_mb: 2047, max_fds: 256, max_procs: 64 };
    let max_restored, max_valid = knix_limit_calls::unpack_grant(knix_limit_calls::pack_grant(max_grant));
    assert(max_valid && max_restored.mem_limit_mb == 2047 && max_restored.max_fds == 256 && max_restored.max_procs == 64);
    assert(knix_limit_calls::arena_bytes(restored) == 192 * 1024 * 1024);
    assert(knix_limit_calls::fd_limit(restored) == 160);
    assert(knix_limit_calls::process_limit(restored) == 12);

    var mem = knix_execution::GuestMemory { arena_limit: 128 * 1024 * 1024 };
    let end = knix_execution::arena_end(mem);
    assert(end == knix_execution::ARENA_END);
    assert(knix_execution::arena_range(knix_execution::ARENA_START + 96 * 1024 * 1024, 4096, end).limit != 0);
    assert(knix_execution::arena_range(knix_execution::ARENA_END, 4096, end).limit == 0);
    var reserved = knix_execution::PageArena {};
    assert(knix_execution::with_mapping(mem.arena, knix_execution::PageRange { knix_execution::ARENA_START, knix_execution::ARENA_START + 512 * 1024 * 1024 }, 0, reserved, end));
    assert(knix_execution::committed_arena_bytes(reserved) == 0);
    var committed = knix_execution::PageArena {};
    assert(knix_execution::with_mapping(reserved, knix_execution::PageRange { knix_execution::ARENA_START + 512 * 1024 * 1024, knix_execution::ARENA_START + 640 * 1024 * 1024 }, knix_execution::CAN_READ | knix_execution::CAN_WRITE, committed, end));
    assert(knix_execution::committed_arena_bytes(committed) == 128 * 1024 * 1024);

    var procs = knix_execution::ProcessRegistry { process_limit: 12 };
    knix_execution::start_group(procs);
    for slot in 1..12 { assert(knix_execution::free_process(procs) == slot); knix_execution::add_child(procs, 0, slot, slot); }
    assert(knix_execution::free_process(procs) == -1);
}

fn check_windows_mounts() {
    var names = knix_ro_mounts::RoMounts {};
    var pairs: u8[:][>..] = [];
    var ro: u8[>..] = [];
    var rw: u8[>..] = [];
    ro.append("/lib\0lib");
    rw.append("/mnt/profile/\0profile\0/run/user/1000\0run\0/dev/shm\0shm");
    var inputs = [ro[..4], ro[5..]];
    var outputs = [rw[..13], rw[14..21], rw[22..36], rw[37..40], rw[41..49], rw[50..]];
    var mask: u64 = 0;
    assert(knix_windows_grants::prepare(names, pairs, inputs[..], outputs[..], false, mask));
    assert(mask == 14 && pairs.len == 8 && pairs[2] == "/mnt/profile" && pairs[3] == "profile");
    var alias_paths: u8[>..] = [];
    alias_paths.append("/usr\0root\0/lib\0root/lib");
    var aliases = [alias_paths[..4], alias_paths[5..9], alias_paths[10..14], alias_paths[15..]];
    var virtual_name: u8[>..] = [];
    knix_windows_grants::guest_executable("root\\lib\\pkg\\tool", aliases[..], virtual_name);
    assert(virtual_name[..] == "/usr/lib/pkg/tool");
    knix_windows_grants::guest_executable("profile\\bin\\tool", pairs[..], virtual_name);
    assert(virtual_name[..] == "/mnt/profile/bin/tool");
    knix_windows_grants::guest_executable("profile2\\tool", pairs[..], virtual_name);
    assert(virtual_name[..] == "profile2\\tool");
    knix_windows_grants::guest_executable("profile/../tool", pairs[..], virtual_name);
    assert(virtual_name[..] == "profile/../tool");
    var host = knix_windows_workspace::Workspace {};
    host.writable_roots = mask;
    host.ro_count = 4;
    for i in 4 {
        for c in pairs[2*i] { host.ro_paths[host.ro_paths_len] = c; host.ro_paths_len += 1; }
        host.ro_paths_len += 1;
    }
    var buf: u8[256] = [0; 256];
    let reply = knix_windows_workspace::list_mounts(host, buf[..]);
    var mount = knix_workspace_files::Mount {};
    assert(knix_workspace_files::decode_mounts(mount, reply, buf[..]));
    assert(knix_workspace_files::hold_directory(mount, 0));
    for i in 4 {
        let token = knix_workspace_transport::RO_TOKEN_BASE + (i as u64);
        assert(knix_workspace_files::hold_directory(mount, token));
        assert(knix_workspace_files::is_ro_token(mount, token) == (i == 0));
        assert(knix_windows_workspace::read_only(host, i) == (i == 0));
    }
    assert(knix_windows_workspace::read_only(host, 4));
    var invalid_reply = reply;
    invalid_reply.size = 16;
    var empty_mount = knix_workspace_files::Mount {};
    assert(!knix_workspace_files::decode_mounts(empty_mount, invalid_reply, buf[..]));
    var files = knix_resources::VirtualFiles {};
    let root = knix_windows_paths::root();
    let dev = knix_windows_paths::child(files, mount, root, "dev");
    let shm = knix_windows_paths::child(files, mount, dev, "shm");
    assert(shm.kind == .WorkspaceDirectory && shm.resource == 4);
    let run = knix_windows_paths::child(files, mount, root, "run");
    let user = knix_windows_paths::child(files, mount, run, "user");
    let runtime = knix_windows_paths::child(files, mount, user, "1000");
    assert(runtime.kind == .WorkspaceDirectory && runtime.resource == 3);
    for invalid in ["/proc", "/dev", "/dev/null", "/", "/lib", "/lib/sub", "/work/x"] {
        var other = knix_ro_mounts::RoMounts {};
        var bad: u8[>..] = [];
        bad.append(invalid);
        var duplicate = [bad[..], rw[14..21]];
        var rejected: u8[:][>..] = [];
        assert(!knix_windows_grants::prepare(other, rejected, inputs[..], duplicate[..], true, mask));
    }
}

fn check_ro_mounts() {
    assert(!knix_ro_mounts::allow_leaf_creation(true,true,true));
    assert(!knix_ro_mounts::allow_leaf_creation(false,false,false));
    assert(knix_ro_mounts::allow_leaf_creation(true,false,true));
    assert(knix_ro_mounts::allow_leaf_creation(true,true,false));
    check_windows_mounts();
    var layered = knix_ro_mounts::RoMounts {};
    assert(knix_ro_mounts::add_mount(layered, "/", false) == 0);
    assert(knix_ro_mounts::add_mount(layered, "/", false) < 0);
    assert(knix_ro_mounts::add_mount(layered, "/bin") == 1);
    var path_out: u8[64] = [1;64];
    assert(knix_ro_mounts::guest_name(layered, 0, "tmp/item", path_out[..]) == 9);
    assert(path_out[..9] == "/tmp/item" && path_out[9] == 0);
    assert(knix_ro_mounts::guest_name(layered, -1, "", path_out[..]) == 5 && path_out[..5] == "/work");
    var profile = knix_ro_mounts::RoMounts {};
    assert(knix_ro_mounts::add_mount(profile, "/mnt/profile", false) == 0);
    assert(knix_ro_mounts::guest_name(profile, 0, "current", path_out[..]) == 20);
    assert(path_out[..20] == "/mnt/profile/current");
    assert(knix_ro_mounts::guest_name(profile, 0, "current", path_out[..20]) < 0);
    assert(knix_ro_mounts::guest_name(profile, 1, "current", path_out[..]) < 0);
    let child, _ = knix_ro_mounts::next_child_component(layered, "/", 0);
    assert(child == "bin");
    var reserved: u8[>..] = [];
    knix_ro_mounts::reserve_root_child(reserved,"/bin");
    knix_ro_mounts::reserve_root_child(reserved,"/config/key");
    assert(knix_ro_mounts::layer_child(reserved[..],"config.txt"));
    assert(!knix_ro_mounts::layer_child(reserved[..],"config"));
    assert(!knix_ro_mounts::layer_child(reserved[..],"bin"));
    assert(!knix_ro_mounts::layer_child(reserved[..],"proc"));
    assert(!knix_ro_mounts::layer_child(reserved[..],"dev"));
    assert(!knix_ro_mounts::layer_child(reserved[..],"sys"));
    var mounts = knix_ro_mounts::RoMounts {};
    assert(knix_ro_mounts::add_mount(mounts, "/") < 0);
    assert(knix_ro_mounts::add_mount(mounts, "relative") < 0);
    assert(knix_ro_mounts::add_mount(mounts, "/usr/lib/") == 0);
    assert(knix_ro_mounts::add_mount(mounts, "/usr/lib") < 0);
    assert(knix_ro_mounts::add_mount(mounts, "/usr/lib/sub") < 0);
    assert(knix_ro_mounts::add_mount(mounts, "/usr") < 0);
    assert(knix_ro_mounts::add_mount(mounts, "/usr/bin") == 1);
    assert(knix_ro_mounts::add_mount(mounts, "/etc") == 2);
    assert(knix_ro_mounts::conflicts_with_file(mounts, "/usr/lib/libc.so.6"));
    assert(knix_ro_mounts::conflicts_with_file(mounts, "/usr"));
    assert(!knix_ro_mounts::conflicts_with_file(mounts, "/tmp/data"));

    let m0, r0 = knix_ro_mounts::match_normalized(mounts, "/usr/lib");
    assert(m0 == 0 && r0 == 8);
    let m1, r1 = knix_ro_mounts::match_normalized(mounts, "/usr/lib/libc.so.6");
    assert(m1 == 0 && r1 == 9);
    let m2, _ = knix_ro_mounts::match_normalized(mounts, "/usr");
    assert(m2 < 0 && knix_ro_mounts::is_ancestor_dir(mounts, "/usr") && knix_ro_mounts::is_ancestor_dir(mounts, "/"));
    assert(!knix_ro_mounts::is_ancestor_dir(mounts, "/tmp"));

    var norm: u8[>..] = [];
    assert(knix_ro_mounts::normalize_absolute("/usr/lib/../../etc/./hosts", norm) && norm[..] == "/etc/hosts");
    assert(knix_ro_mounts::normalize_absolute("/a/../../../../b", norm) && norm[..] == "/b");

    let c0, n0 = knix_ro_mounts::next_child_component(mounts, "/", 0);
    assert(c0 == "usr" && n0 == 1);
    let c1, n1 = knix_ro_mounts::next_child_component(mounts, "/", n0);
    assert(c1 == "etc" && n1 == 3);
    let c2, _ = knix_ro_mounts::next_child_component(mounts, "/", n1);
    assert(c2.len == 0);
    let u0, un0 = knix_ro_mounts::next_child_component(mounts, "/usr", 0);
    assert(u0 == "lib" && un0 == 1);
    let u1, un1 = knix_ro_mounts::next_child_component(mounts, "/usr", un0);
    assert(u1 == "bin" && un1 == 2);
    let u2, _ = knix_ro_mounts::next_child_component(mounts, "/usr", un1);
    assert(u2.len == 0);

    // Writable /work mount coexists with RO mounts and rejects overlapping paths.
    let w_idx = knix_ro_mounts::add_mount(mounts, "/work", false);
    assert(w_idx == 3 && !mounts.records[w_idx].read_only && mounts.records[0].read_only);
    assert(knix_ro_mounts::add_mount(mounts, "/work/sub", true) < 0);
    assert(knix_ro_mounts::conflicts_with_file(mounts, "/work/data"));

    // Opt-in nested mounts match longest prefix (used by Linux container bind mounts).
    var nested = knix_ro_mounts::RoMounts {};
    assert(knix_ro_mounts::add_mount(nested, "/etc", true, true) == 0);
    assert(knix_ro_mounts::add_mount(nested, "/etc/coredns", true, true) == 1);
    assert(knix_ro_mounts::add_mount(nested, "/etc/coredns", true, true) < 0);
    let nm0, nr0 = knix_ro_mounts::match_normalized(nested, "/etc/hosts");
    assert(nm0 == 0 && nr0 == 5);
    let nm1, nr1 = knix_ro_mounts::match_normalized(nested, "/etc/coredns/Corefile");
    assert(nm1 == 1 && nr1 == 13);
}

fn check_linux_fast() {
    let used: knix_linux_fast::Range[3] = [
        knix_linux_fast::Range { 0x400000, 0x410000 },
        knix_linux_fast::Range { knix_execution::STACK_BASE - 4096, knix_execution::STACK_TOP },
        knix_linux_fast::Range { knix_execution::ARENA_START, knix_execution::ARENA_END },
    ];
    let base = knix_linux_fast::choose_base(0x410000, 8192, used[..], knix_execution::USER_END);
    assert(base == 0x500000 && (base & 4095) == 0);

    var x64_code: u8[1024] = [0; 1024];
    let xlen = knix_linux_fast::emit_x64(x64_code[..]);
    assert(xlen > 200 && xlen <= 1024 && x64_code[0] == 0xe9);
    assert(x64_code[16] == 0x4c && x64_code[17] == 0x8b && x64_code[xlen - 3] == 0x0f && x64_code[xlen - 2] == 0x05 && x64_code[xlen - 1] == 0xc3);

    var arm_code: u8[1024] = [0; 1024];
    let alen = knix_linux_fast::emit_arm64(arm_code[..]);
    assert(alen > 200 && alen <= 1024 && (alen & 3) == 0);

    // Patching x86-64 `mov r9, [rsp+8]; syscall; ret` replaces only the first 5 bytes with `jmp rel32`.
    var x64_seg: u8[12] = [0x90, 0x90, 0x4c, 0x8b, 0x4c, 0x24, 0x08, 0x0f, 0x05, 0xc3, 0x90, 0x90];
    assert(knix_linux_fast::patch_x64(x64_seg[..], 0x401000, base) == 1);
    assert(x64_seg[2] == 0xe9 && x64_seg[7] == 0x0f && x64_seg[8] == 0x05 && x64_seg[9] == 0xc3);

    // Patching AArch64 `svc #0; ret` replaces only `svc #0` with `b rel26`, leaving `ret` intact.
    var arm_seg: u8[8] = [0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6];
    assert(knix_linux_fast::patch_arm64(arm_seg[..], 0x401000, base) == 1);
    assert((arm_seg[3] & 0xfc) == 0x14 && arm_seg[4] == 0xc0 && arm_seg[5] == 0x03 && arm_seg[6] == 0x5f && arm_seg[7] == 0xd6);
}

fn check_image_mappings() {
    // Exercise replacements, partial unmaps and joins against a page bitmap.
    var m = knix_execution::ImageMappings {};
    var pages: bool[128] = [false;128];
    var seed: i64 = 101;
    for _ in 2048 {
        seed = (seed*48271)%2147483647;
        let first = seed%128;
        let last = min(128,first+(seed/128)%24);
        let mapped = (seed&0x10000) != 0;
        if mapped { knix_execution::own_mapping(m,first as u64,last as u64); }
        else { knix_execution::forget_mapping(m,first as u64,last as u64); }
        for j in last-first { pages[first+j] = mapped; }
        var cursor: i64 = 0;
        for r,i in m.ranges {
            assert(r.start < r.limit && r.limit <= 128);
            assert(i == 0 || m.ranges[i-1].limit < r.start);
            while cursor < (r.start as i64) { assert(!pages[cursor]); cursor += 1; }
            while cursor < (r.limit as i64) { assert(pages[cursor]); cursor += 1; }
        }
        while cursor < 128 { assert(!pages[cursor]); cursor += 1; }
    }
}

fn check_poll_rounds() {
    var s = knix_darwin_threads::State {};
    let slots: i64[4] = [0, 7, 19, 63];
    for slot in slots {
        s.group.entries[slot].id = (slot+1) as i32;
        s.slots[slot].polling = true;
    }
    for round in 5 {
        var waited: i32 = 0;
        for slot in slots {
            s.current = slot;
            waited += knix_darwin_events::idle_slice(s);
        }
        assert(waited == (if round == 0 { 0 } else { 1 }));
    }
    s.slots[7].polling = false;
    assert(knix_darwin_events::idle_slice(s) == 0 && s.poll_seen == 0);
    s.slots[7].polling = true;
    assert(knix_darwin_events::idle_slice(s) == 0);
    assert(knix_darwin_events::idle_slice(s) == 1);
}

fn check_guest_netlink() {
    var sockets = knix_unix_sockets::UnixSockets {};
    var table = knix_resources::DescriptorTable {};
    let creds = knix_policy::Credentials {};
    let fd = knix_windows_sockets::create_socket(table,sockets,creds,42,16,2,0);
    let alt = knix_windows_sockets::create_socket(table,sockets,creds,42,16,3,0);
    let events = knix_windows_sockets::create_socket(table,sockets,creds,42,16,0x80803,15);
    assert(fd >= 0 && alt >= 0 && events >= 0 && table.close_on_exec[events]);
    assert(knix_windows_sockets::create_socket(table,sockets,creds,42,16,3,99) == -93);
    let route = table.descriptions[table.entries[fd]].resource;
    let other = table.descriptions[table.entries[alt]].resource;
    let monitor = table.descriptions[table.entries[events]].resource;
    assert(sockets.entries[route].nl_type == 2 && sockets.entries[monitor].nl_type == 3);
    assert(knix_guest_netlink::bind(sockets,monitor,42,0,2) == 0);
    assert(knix_elf::le32(sockets.entries[monitor].addr.bytes[..],8) == 2);
    var query: u8[20] = [0;20];
    query[0] = 17;
    query[4] = 18;
    query[6] = 1;
    query[7] = 3;
    query[8] = 91;
    assert(knix_guest_netlink::request(sockets,monitor,42,3,query[..]) == -1);
    assert(!knix_unix_sockets::socket_readiness(sockets,monitor).readable);
    assert(knix_guest_netlink::request(sockets,route,42,3,query[..16]) == -22);
    assert(sockets.entries[route].state == .Unbound);
    let masks: i64[4] = [knix_linux_netlink::interfaces(.Offline,false),
        knix_linux_netlink::interfaces(.Loopback,false),knix_linux_netlink::interfaces(.Online,true),
        knix_linux_netlink::interfaces(.Online,false)];
    var reply: u8[192] = [0;192];
    for mask in 4 {
        assert(masks[mask] == mask);
        for op in 2 {
            query[4] = if op == 0 { 18 } else { 22 };
            assert(knix_guest_netlink::request(sockets,route,42,mask,query[..]) == 20);
            assert(knix_unix_sockets::socket_readiness(sockets,route).readable);
            let msg, ok = knix_unix_sockets::msg_pop(sockets,route);
            assert(ok && msg.sender_pid == 0 && msg.sender.kind == .Netlink);
            assert(knix_elf::le32(msg.sender.bytes[..],4) == 0);
            let count = knix_unix_sockets::rx_peek(sockets,route,reply[..]);
            assert(count == msg.payload_len);
            let has_loopback = (mask & 1) != 0;
            let online = (mask & 2) != 0;
            let lo_size = if op == 0 { 40 } else { 104 };
            let out_size = if op == 0 { 44 } else { 40 };
            assert(count == 20 + (if has_loopback { lo_size } else { 0 }) + (if online { out_size } else { 0 }));
            assert(knix_elf::le16(reply[..],count-16) == 3);
            assert(knix_elf::le32(reply[..],count-12) == 91 && knix_elf::le32(reply[..],count-8) == 42);
            if online {
                let start: i64 = if has_loopback { 40 } else { 0 };
                if op == 0 { assert(reply[start+36..start+41] == "knix0"); }
                else { assert(reply[start+28] == 192 && reply[start+30] == 2 && reply[start+31] == 1); }
            }
            knix_unix_sockets::rx_consume(sockets,route,count);
            assert(!knix_unix_sockets::socket_readiness(sockets,route).readable);
        }
    }
    assert(knix_guest_netlink::bind(sockets,other,42,42,0) == -98);
    assert(knix_guest_netlink::bind(sockets,other,42,0,0) == 0);
    assert(knix_elf::le32(sockets.entries[other].addr.bytes[..],4) != 42);
    var released: i64[>..] = [];
    knix_unix_sockets::close_socket(sockets,route,released);
    assert(sockets.entries[route].nl_protocol == -1);
}

fn check_unix_sockets() {
    var sockets = knix_unix_sockets::UnixSockets {};
    let srv = knix_unix_sockets::alloc_socket(sockets, .Stream, 1, 1000, 1000);
    let cli = knix_unix_sockets::alloc_socket(sockets, .Stream, 1, 1000, 1000);
    assert(srv == 0 && cli == 1);

    let paddr = knix_unix_sockets::make_pathname("/work/app.sock");
    assert(knix_unix_sockets::bind_socket(sockets, srv, paddr) == 0);
    assert(sockets.bound_pathname_count == 1);
    assert(knix_unix_sockets::bind_socket(sockets, cli, paddr) == -98);
    assert(knix_unix_sockets::find_bound_pathname(sockets, "/work/app.sock") == srv);
    assert(knix_unix_sockets::listen_socket(sockets, srv, 4, 2, 1001, 1002) == 0);
    assert(!knix_unix_sockets::socket_readiness(sockets, srv).readable);

    let peer = knix_unix_sockets::alloc_socket(sockets, .Stream, 1, 1000, 1000);
    assert(knix_unix_sockets::can_accept_connect(sockets, srv));
    sockets.entries[srv].passcred = true;
    knix_unix_sockets::enqueue_accept(sockets, srv, cli, peer, 3, 1003, 1004);
    // Inherited descriptors retain the identities at listen/connect, even after relisten.
    assert(knix_unix_sockets::listen_socket(sockets, srv, 4, 4, 1005, 1006) == 0);
    assert(sockets.entries[cli].peer_pid == 2 && sockets.entries[cli].peer_uid == 1001 && sockets.entries[cli].peer_gid == 1002);
    assert(sockets.entries[peer].peer_pid == 3 && sockets.entries[peer].peer_uid == 1003 && sockets.entries[peer].peer_gid == 1004);
    assert(knix_unix_sockets::capture_credentials(sockets, cli, peer));
    assert(knix_unix_sockets::rx_append(sockets, peer, "hello"));
    sockets.entries[srv].passcred = false;
    assert(knix_unix_sockets::socket_readiness(sockets, srv).readable);
    assert(knix_unix_sockets::pop_accept(sockets, srv) == peer);
    assert(!knix_unix_sockets::socket_readiness(sockets, srv).readable);

    assert(sockets.entries[peer].passcred && !sockets.entries[peer].pending_accept);
    sockets.entries[peer].passcred = false;
    assert(!knix_unix_sockets::capture_credentials(sockets, cli, peer));
    assert(knix_unix_sockets::rx_available(sockets, peer) == 5);
    assert(knix_unix_sockets::socket_readiness(sockets, peer).readable);
    var out: u8[5] = [0; 5];
    assert(knix_unix_sockets::rx_peek(sockets, peer, out[..]) == 5 && out[..] == "hello");
    knix_unix_sockets::rx_consume(sockets, peer, 5);
    assert(knix_unix_sockets::rx_available(sockets, peer) == 0);

    // Shutdown write propagates RDHUP + readable EOF to peer.
    assert(knix_unix_sockets::shutdown_socket(sockets, cli, knix_unix_sockets::SHUT_WR) == 0);
    let pr = knix_unix_sockets::socket_readiness(sockets, peer);
    assert(pr.readable && pr.rdhup);

    // Unlink detaches pathname while keeping listener alive.
    assert(knix_unix_sockets::unlink_pathname(sockets, "/work/app.sock"));
    assert(sockets.bound_pathname_count == 0);
    assert(knix_unix_sockets::find_bound_pathname(sockets, "/work/app.sock") < 0);

    // Closing a socket drains queued SCM_RIGHTS and wakes peer with HUP.
    var qm = knix_unix_sockets::QueuedMessage { payload_len: 1, rights_count: 1 };
    qm.rights[0] = 7;
    assert(knix_unix_sockets::msg_push(sockets, peer, qm));
    var drained: i64[>..] = [];
    knix_unix_sockets::close_socket(sockets, peer, drained);
    assert(drained.len == 1 && drained[0] == 7);
    assert(sockets.entries[cli].peer_closed && knix_unix_sockets::socket_readiness(sockets, cli).hup);

    // Closing a pathname socket leaves a stale inode until unlink (returning -2 / ECONNREFUSED on lookup).
    let stale_s = knix_unix_sockets::alloc_socket(sockets, .Stream, 1, 1000, 1000);
    let stale_addr = knix_unix_sockets::make_pathname("/work/stale.sock");
    assert(knix_unix_sockets::bind_socket(sockets, stale_s, stale_addr) == 0);
    var drained_stale: i64[>..] = [];
    knix_unix_sockets::close_socket(sockets, stale_s, drained_stale);
    assert(knix_unix_sockets::find_bound(sockets, stale_addr) == -2);
    assert(knix_unix_sockets::find_bound_pathname(sockets, "/work/stale.sock") >= 0);
    assert(knix_unix_sockets::unlink_pathname(sockets, "/work/stale.sock"));
    assert(knix_unix_sockets::find_bound_pathname(sockets, "/work/stale.sock") < 0);

    // Autobind creates a unique abstract address.
    let dg = knix_unix_sockets::alloc_socket(sockets, .Datagram, 1, 1000, 1000);
    assert(knix_unix_sockets::autobind(sockets, dg));
    assert(sockets.entries[dg].addr.kind == .Abstract && sockets.entries[dg].addr.len == 5);
    var drained2: i64[>..] = [];
    knix_unix_sockets::close_socket(sockets, dg, drained2);
    knix_unix_sockets::close_socket(sockets, cli, drained2);
    knix_unix_sockets::close_socket(sockets, srv, drained2);
}

fn check_domain_modules() {
    // domain.attestation.launch
    let min_tcb = knix_attestation::TcbVersion { bootloader: 10, tee: 2, snp: 14, microcode: 200 };
    assert(knix_attestation::meets_minimum(min_tcb, min_tcb));
    assert(knix_attestation::meets_minimum(knix_attestation::TcbVersion { 11, 3, 15, 201 }, min_tcb));
    assert(!knix_attestation::meets_minimum(knix_attestation::TcbVersion { 9, 2, 14, 200 }, min_tcb));
    assert(!knix_attestation::meets_minimum(knix_attestation::TcbVersion { 10, 1, 14, 200 }, min_tcb));
    assert(!knix_attestation::meets_minimum(knix_attestation::TcbVersion { 10, 2, 13, 200 }, min_tcb));
    assert(!knix_attestation::meets_minimum(knix_attestation::TcbVersion { 10, 2, 14, 199 }, min_tcb));

    // domain.execution.clock_wait & domain.execution.timers
    let cw = knix_execution::ClockWait { deadline_ns: 500, clock: .Boottime, remainder: 40 };
    assert(cw.deadline_ns == 500 && cw.clock == .Boottime && cw.remainder == 40);
    var timers = knix_timers::Timers {};
    assert(knix_timers::free_slot(timers) == 0 && knix_timers::timer_slot(timers, 0) == -1);
    timers.entries[0].id = 7;
    assert(knix_timers::timer_slot(timers, 7) == 0 && knix_timers::free_slot(timers) == 1);
    var sched = knix_timers::Schedule {};
    knix_timers::set(sched, .Monotonic, 1000, 250, 100, false);
    assert(sched.deadline == 1250 && knix_timers::remaining(sched, 1100) == 150);
    assert(knix_timers::expire(sched, 1249) == 0);
    assert(knix_timers::expire(sched, 1500) == 3 && sched.deadline == 1550);
    knix_timers::set(sched, .Realtime, 1000, 5000, 0, true);
    assert(sched.clock == .Realtime && sched.deadline == 5000);
    assert(knix_timers::expire(sched, 5000) == 1 && sched.deadline == -1);
    knix_timers::set(sched, .Monotonic, knix_timers::MAX_INTERVAL - 10, 50, 0, false);
    assert(sched.deadline == knix_timers::MAX_INTERVAL);
    knix_timers::set(sched, .Monotonic, 1000, 0, 0, false);
    assert(sched.deadline == -1 && knix_timers::remaining(sched, 1000) == 0);
    assert(knix_timers::add_overruns(5, 3) == 8);
    assert(knix_timers::add_overruns(knix_timers::MAX_OVERRUN - 2, 10) == knix_timers::MAX_OVERRUN);

    // domain.execution.resource_limits
    assert(knix_limits::scheduling_resource(.Nice) && knix_limits::scheduling_resource(.RealtimePriority));
    assert(!knix_limits::scheduling_resource(.FileSize) && !knix_limits::scheduling_resource(.OpenFiles));
    var limits = knix_limits::Limits {};
    assert(knix_limits::current(limits, .Core).hard == 0);
    assert(knix_limits::current(limits, .Stack).soft == knix_execution::STACK_SIZE);
    assert(knix_limits::change(limits, .FileSize, knix_limits::Limit { 200, 100 }) == .Invalid);
    assert(knix_limits::change(limits, .Core, knix_limits::Limit { 0, 1 }) == .Permission);
    assert(knix_limits::change(limits, .FileSize, knix_limits::Limit { 4096, 8192 }) == .None);
    assert(knix_limits::current(limits, .FileSize).soft == 4096 && knix_limits::current(limits, .FileSize).hard == 8192);
    assert(knix_limits::change(limits, .FileSize, knix_limits::Limit { 4096, 16384 }) == .Permission);
    assert(knix_limits::current(limits, .Cpu).soft == knix_limits::INFINITY);
    assert(knix_limits::current(limits, .Data).soft == knix_limits::INFINITY);
    assert(knix_limits::current(limits, .Processes).soft == 64);
    assert(knix_limits::current(limits, .MemoryLock).soft == 65536);
    assert(knix_limits::current(limits, .AddressSpace).soft == knix_limits::INFINITY);
    assert(knix_limits::change(limits, .AddressSpace, knix_limits::Limit { 1048576, 2097152 }) == .None);
    assert(knix_limits::current(limits, .AddressSpace).soft == 1048576);
    assert(knix_limits::change(limits, .Data, knix_limits::Limit { 65536, 65536 }) == .None);
    assert(knix_limits::current(limits, .Data).soft == 65536);
    assert(knix_limits::change(limits, .Processes, knix_limits::Limit { 2, 4 }) == .None);
    assert(knix_limits::current(limits, .Processes).soft == 2);
    let r_cpu, ok_cpu = knix_limit_abi::resource(0);
    let r_data, ok_data = knix_limit_abi::resource(2);
    let r_nproc, ok_nproc = knix_limit_abi::resource(6);
    let r_mlock, ok_mlock = knix_limit_abi::resource(8);
    let r_as, ok_as = knix_limit_abi::resource(9);
    assert(ok_cpu && r_cpu == .Cpu && ok_data && r_data == .Data && ok_nproc && r_nproc == .Processes);
    assert(ok_mlock && r_mlock == .MemoryLock && ok_as && r_as == .AddressSpace);
    var brk_mem = knix_execution::GuestMemory {};
    let brk_base = knix_execution::default_brk_base(brk_mem);
    assert(brk_base > knix_execution::ARENA_START && brk_base < knix_execution::arena_end(brk_mem));
    assert(brk_base % knix_execution::PAGE_SIZE == 0);
    assert(knix_execution::total_mapped_bytes(brk_mem) == knix_execution::STACK_SIZE);

    // domain.policy.identity & domain.policy.credentials
    assert(knix_policy::parse_guest_id("0") == 0);
    assert(knix_policy::parse_guest_id("1000") == 1000);
    assert(knix_policy::parse_guest_id("4294967294") == 4294967294);
    assert(knix_policy::parse_guest_id("") == knix_policy::UNCHANGED_ID);
    assert(knix_policy::parse_guest_id("4294967295") == knix_policy::UNCHANGED_ID);
    assert(knix_policy::parse_guest_id("12a") == knix_policy::UNCHANGED_ID);
    assert(knix_policy::parse_guest_id("10000000000") == knix_policy::UNCHANGED_ID);
    var creds = knix_policy::launch_credentials(knix_policy::Identity { 1000, 2000 });
    assert(creds.user.real == 1000 && creds.group.effective == 2000);
    let _, bad_res = knix_policy::change_credentials(creds, knix_policy::CredentialChange { .SetId, true, knix_policy::UNCHANGED_ID });
    assert(bad_res == .Invalid);
    let _, denied_res = knix_policy::change_credentials(creds, knix_policy::CredentialChange { .SetId, true, 0 });
    assert(denied_res == .Denied);
    var root_creds = knix_policy::launch_credentials(knix_policy::Identity { 0, 0 });
    let drop_res: knix_policy::CredentialResult;
    root_creds, drop_res = knix_policy::change_credentials(root_creds, knix_policy::CredentialChange { .SetAll, true, 1000, 1000, 0 });
    assert(drop_res == .Applied && root_creds.user.effective == 1000 && root_creds.user.saved == 0);
    let swap_res: knix_policy::CredentialResult;
    root_creds, swap_res = knix_policy::change_credentials(root_creds, knix_policy::CredentialChange { .SetId, true, 0 });
    assert(swap_res == .Applied && root_creds.user.effective == 0 && root_creds.user.filesystem == 0);
    let fs_res: knix_policy::CredentialResult;
    root_creds, fs_res = knix_policy::change_credentials(root_creds, knix_policy::CredentialChange { .SetFilesystem, true, 500 });
    assert(fs_res == .Applied && root_creds.user.filesystem == 500);
    let grp_res: knix_policy::CredentialResult;
    root_creds, grp_res = knix_policy::change_credentials(root_creds, knix_policy::CredentialChange { .SetRealEffective, false, 40, 41 });
    assert(grp_res == .Applied && root_creds.group.real == 40 && root_creds.group.effective == 41 && root_creds.group.saved == 41);

    // domain.resources.device_nodes
    assert(knix_devices::find("null") == knix_devices::NULL);
    assert(knix_devices::find("zero") == knix_devices::ZERO);
    assert(knix_devices::find("full") == knix_devices::FULL);
    assert(knix_devices::find("random") == knix_devices::RANDOM);
    assert(knix_devices::find("urandom") == knix_devices::URANDOM);
    assert(knix_devices::find("tty0") == -1);
    for m in knix_devices::MINORS { assert(knix_devices::find(knix_devices::name(m)) == m); }

    // domain.resources.event_counters
    var counter = knix_event_counters::Counter {};
    assert(knix_event_counters::try_add(counter, 3) && counter.count == 3 && counter.writes == 1);
    assert(!knix_event_counters::try_add(counter, knix_event_counters::MAX_COUNT));
    assert(knix_event_counters::take(counter) == 3 && counter.count == 0 && counter.reads == 1);
    var sem = knix_event_counters::Counter { semaphore: true };
    assert(knix_event_counters::try_add(sem, 2));
    assert(knix_event_counters::take(sem) == 1 && knix_event_counters::take(sem) == 1 && knix_event_counters::take(sem) == 0);

    // domain.resources.event_polls
    var ep_table = knix_resources::DescriptorTable {};
    let ep0 = knix_resources::open_resource(ep_table, .EventPoll, 0);
    let ep1 = knix_resources::open_resource(ep_table, .EventPoll, 0);
    let ep2 = knix_resources::open_resource(ep_table, .EventPoll, 0);
    let ep3 = knix_resources::open_resource(ep_table, .EventPoll, 0);
    let ep4 = knix_resources::open_resource(ep_table, .EventPoll, 0);
    let ep5 = knix_resources::open_resource(ep_table, .EventPoll, 0);
    var polls = knix_event_polls::EventPolls {};
    let d0 = knix_resources::slot(ep_table, knix_resources::GuestFd { ep0 });
    var listeners = knix_event_polls::EventPolls {};
    for worker in 3 {
        listeners.registrations.push(knix_event_polls::Registration {
            owner: worker, owner_identity: 1, descriptor: 4, target: 4, target_identity: 7, nested: false,
            interest: 1, edge: false, oneshot: false, data: 0, exclusive: worker != 2,
        });
    }
    for cycle in 4 {
        for i in 3 { knix_event_polls::refresh(listeners, i, 1, 1, 4, 0, 0); }
        assert(knix_event_polls::pending(listeners, cycle % 2));
        assert(!knix_event_polls::pending(listeners, 1 - cycle % 2));
        assert(knix_event_polls::pending(listeners, 2));
        for i in 3 { knix_event_polls::refresh(listeners, i, 0, 1, 4, 0, 0); }
    }
    let d1 = knix_resources::slot(ep_table, knix_resources::GuestFd { ep1 });
    let d2 = knix_resources::slot(ep_table, knix_resources::GuestFd { ep2 });
    let d3 = knix_resources::slot(ep_table, knix_resources::GuestFd { ep3 });
    let d4 = knix_resources::slot(ep_table, knix_resources::GuestFd { ep4 });
    let d5 = knix_resources::slot(ep_table, knix_resources::GuestFd { ep5 });
    assert(!knix_event_polls::permits_nesting(polls, d0, d0));
    assert(knix_event_polls::permits_nesting(polls, d0, d1));
    polls.registrations.push(knix_event_polls::Registration {
        owner: d0, owner_identity: ep_table.descriptions[d0].identity, descriptor: ep1,
        target: d1, target_identity: ep_table.descriptions[d1].identity, nested: true, interest: 1, edge: false, oneshot: false, data: 11,
    });
    assert(!knix_event_polls::permits_nesting(polls, d1, d0));
    polls.registrations.push(knix_event_polls::Registration {
        owner: d1, owner_identity: ep_table.descriptions[d1].identity, descriptor: ep2,
        target: d2, target_identity: ep_table.descriptions[d2].identity, nested: true, interest: 1, edge: true, oneshot: false, data: 22,
    });
    polls.registrations.push(knix_event_polls::Registration {
        owner: d2, owner_identity: ep_table.descriptions[d2].identity, descriptor: ep3,
        target: d3, target_identity: ep_table.descriptions[d3].identity, nested: true, interest: 1, edge: false, oneshot: true, data: 33,
    });
    assert(knix_event_polls::permits_nesting(polls, d3, d4));
    polls.registrations.push(knix_event_polls::Registration {
        owner: d3, owner_identity: ep_table.descriptions[d3].identity, descriptor: ep4,
        target: d4, target_identity: ep_table.descriptions[d4].identity, nested: true, interest: 1, edge: false, oneshot: false, data: 44,
    });
    assert(!knix_event_polls::permits_nesting(polls, d4, d5));
    assert(knix_event_polls::find(polls, d0, ep1, d1) == 0);
    knix_event_polls::refresh(polls, 1, 1, 1, 4, 1, 0);
    assert(knix_event_polls::pending(polls, d1) && knix_event_polls::next(polls, d1, polls.sequence) == 1);
    knix_event_polls::delivered(polls, 1);
    assert(!knix_event_polls::pending(polls, d1));
    knix_event_polls::notify(polls, 2, 1);
    assert(knix_event_polls::pending(polls, d2));
    knix_event_polls::delivered(polls, 2);
    assert(!polls.registrations[2].enabled);
    knix_resources::close_descriptor(ep_table, knix_resources::GuestFd { ep4 });
    knix_event_polls::purge(polls, ep_table);
    assert(knix_event_polls::find(polls, d3, ep4, d4) == -1);

    // domain.resources.file_metadata
    let reg_meta = knix_resources::FileMetadata { mode: 0x81a0, uid: 1000, gid: 2000 };
    assert(knix_resources::can_access(reg_meta, 1000, 2000, 6));
    assert(!knix_resources::can_access(reg_meta, 1000, 2000, 1));
    assert(knix_resources::can_access(reg_meta, 1001, 2000, 4) && !knix_resources::can_access(reg_meta, 1001, 2000, 2));
    assert(!knix_resources::can_access(reg_meta, 1001, 2001, 4));
    assert(knix_resources::can_access(reg_meta, 0, 0, 6) && !knix_resources::can_access(reg_meta, 0, 0, 1));
    let dir_meta = knix_resources::FileMetadata { mode: 0x41c0, uid: 1000, gid: 2000 };
    assert(knix_resources::can_access(dir_meta, 0, 0, 1));

    // domain.resources.pipes
    var pipe_table = knix_resources::DescriptorTable {};
    let p_slot = knix_pipes::unused_slot(pipe_table);
    assert(p_slot == 0);
    let pr = knix_resources::open_resource(pipe_table, .PipeRead, p_slot);
    let pw = knix_resources::open_resource(pipe_table, .PipeWrite, p_slot);
    assert(pr >= 0 && pw >= 0);
    assert(knix_pipes::has_end(pipe_table, p_slot, .PipeRead) && knix_pipes::has_end(pipe_table, p_slot, .PipeWrite));
    assert(knix_pipes::unused_slot(pipe_table) == 1);
    var pipes = knix_pipes::Pipes {};
    assert(knix_pipes::append(pipes, p_slot, "abcd") && knix_pipes::available(pipes, p_slot) == 4);
    var pbuf: u8[4] = [0; 4];
    assert(knix_pipes::take(pipes, p_slot, pbuf[..2]) && pbuf[..2] == "ab");
    assert(knix_pipes::take(pipes, p_slot, pbuf[..2]) && pbuf[..2] == "cd" && knix_pipes::available(pipes, p_slot) == 0);
    var big: u8[4096] = [7; 4096];
    for _ in 16 { assert(knix_pipes::append(pipes, p_slot, big[..])); }
    assert(!knix_pipes::append(pipes, p_slot, "x"));
    assert(knix_pipes::take(pipes, p_slot, pbuf[..1]) && pipes.buffers[p_slot].space_reopened == 1);
    knix_pipes::reset(pipes, p_slot);
    assert(knix_pipes::available(pipes, p_slot) == 0);

    // domain.resources.terminals
    var terms = knix_terminals::Terminals {};
    let t_slot = knix_terminals::free_slot(terms);
    assert(t_slot == 0);
    knix_terminals::allocate(terms, t_slot);
    let tty: knix_terminals::Terminal& = terms.entries[t_slot];
    knix_terminals::attach(tty, 55, 55);
    assert(knix_terminals::controlling(terms, 55) == t_slot);
    let tin = terms.input[..knix_terminals::CAPACITY];
    let tout = terms.output[..knix_terminals::CAPACITY];
    let ok1, ev1 = knix_terminals::input_byte(tty, tin, tout, 97);
    let ok2, ev2 = knix_terminals::input_byte(tty, tin, tout, 98);
    let ok3, ev3 = knix_terminals::input_byte(tty, tin, tout, 127); // erase 'b'
    let ok4, ev4 = knix_terminals::input_byte(tty, tin, tout, 13);  // ICRNL -> '\n'
    assert(ok1 && ok2 && ok3 && ok4 && ev1 == .None && ev2 == .None && ev3 == .None && ev4 == .None);
    assert(knix_terminals::readable(tty, tin, false) == 2);
    var line: u8[8] = [0; 8];
    assert(knix_terminals::take(tty, tin, false, line[..]) == 2 && line[..2] == "a\n");
    let _, sig_ev = knix_terminals::input_byte(tty, tin, tout, 3); // Ctrl-C -> Interrupt
    assert(sig_ev == .Interrupt);
    let _, stop_ev = knix_terminals::input_byte(tty, tin, tout, 19); // Ctrl-S -> pause output
    assert(stop_ev == .None && tty.output_paused);
    let _, start_ev = knix_terminals::input_byte(tty, tin, tout, 17); // Ctrl-Q -> resume
    assert(start_ev == .None && !tty.output_paused);
    assert(knix_terminals::output_byte(tty, tout, 10)); // OPOST|ONLCR -> \r\n
    var mread: u8[32] = [0; 32];
    let avail_m = knix_terminals::next_read(tty, true);
    assert(avail_m >= 2 && knix_terminals::take(tty, tout, true, mread[..avail_m]) == avail_m);
    assert(mread[avail_m - 2] == 13 && mread[avail_m - 1] == 10);
    var raw_attr = tty.attributes;
    raw_attr.local &= ~knix_terminals::ICANON;
    knix_terminals::set_attributes(tty, raw_attr, tin, true);
    assert(!knix_terminals::canonical(tty));
    knix_terminals::close_input(tty, tin);
    knix_terminals::hang_up(tty);
    assert(tty.hung_up && tty.input_closed);
    knix_terminals::detach(tty);
    assert(knix_terminals::controlling(terms, 55) == -1);

    // domain.resources.workspace
    assert(knix_workspace::mount_member("/work") == 5);
    assert(knix_workspace::mount_member("/work/sub") == 6);
    assert(knix_workspace::mount_member("/./work//a") == 9);
    assert(knix_workspace::mount_member("/other") == -1);
    assert(knix_workspace::mount_member("/worker") == -1);
    assert(knix_workspace::ends_in_dot(".") && knix_workspace::ends_in_dot("/a/.") && knix_workspace::ends_in_dot("/a/./"));
    assert(!knix_workspace::ends_in_dot("/a/..") && !knix_workspace::ends_in_dot("/a/b.") && !knix_workspace::ends_in_dot(""));

    // domain.policy.net_policy
    assert(knix_net_policy::pod_connect_result(true,-2) == -111);
    assert(knix_net_policy::pod_connect_result(true,-111) == -111);
    assert(knix_net_policy::pod_connect_result(true,0) == 0);
    assert(knix_net_policy::pod_connect_result(true,-13) == -13);
    assert(knix_net_policy::pod_connect_result(false,-2) == -2);
    assert(knix_net_policy::is_blocked_egress_ipv4(knix_net_policy::ipv4_be(127, 0, 0, 1)));
    assert(knix_net_policy::is_blocked_egress_ipv4(knix_net_policy::ipv4_be(10, 0, 0, 1)));
    assert(knix_net_policy::is_blocked_egress_ipv4(knix_net_policy::ipv4_be(172, 16, 0, 1)));
    assert(knix_net_policy::is_blocked_egress_ipv4(knix_net_policy::ipv4_be(192, 168, 1, 1)));
    assert(knix_net_policy::is_blocked_egress_ipv4(knix_net_policy::ipv4_be(169, 254, 169, 254)));
    assert(knix_net_policy::is_blocked_egress_ipv4(knix_net_policy::ipv4_be(100, 64, 0, 1)));
    assert(!knix_net_policy::is_blocked_egress_ipv4(knix_net_policy::ipv4_be(1, 1, 1, 1)));
    assert(!knix_net_policy::is_blocked_egress_ipv4(knix_net_policy::ipv4_be(8, 8, 8, 8)));
    assert(knix_net_policy::is_blocked_egress_ipv6(0, 1));
    assert(knix_net_policy::is_blocked_egress_ipv6(0xfd00000000000000, 1));
    assert(knix_net_policy::is_blocked_egress_ipv6(0xfe80000000000000, 1));
    assert(knix_net_policy::is_blocked_egress_ipv6(0, 0x0000ffff0a000001));
    assert(!knix_net_policy::is_blocked_egress_ipv6(0x2606470047000000, 0x1111));
    assert(knix_net_policy::is_allowed_preview_port(80) && knix_net_policy::is_allowed_preview_port(443));
    assert(knix_net_policy::is_allowed_preview_port(8080) && !knix_net_policy::is_allowed_preview_port(22));
    assert(!knix_net_policy::is_allowed_preview_port(4050) && !knix_net_policy::is_allowed_preview_port(5432));
    assert(knix_net_policy::domain_matches_rule("API.GitHub.COM.", "*.github.com"));
    assert(knix_net_policy::domain_matches_rule("github.com", "*.github.com"));
    assert(!knix_net_policy::domain_matches_rule("evilgithub.com", "*.github.com"));
    var dns_req: u8[28] = [0; 28];
    dns_req[0] = 0x12; dns_req[1] = 0x34; dns_req[2] = 0x01; dns_req[5] = 1;
    dns_req[12] = 3; dns_req[13] = 119; dns_req[14] = 119; dns_req[15] = 119;
    dns_req[16] = 0; dns_req[18] = 1; dns_req[20] = 1;
    var dns_out: u8[32] = [0; 32];
    let rlen = knix_net_policy::build_dns_refused_reply(dns_req[..21], dns_out[..]);
    assert(rlen == 21 && dns_out[0] == 0x12 && dns_out[1] == 0x34 && (dns_out[3] & 0x0f) == 5);
    assert(!knix_net_policy::dns_reply_has_blocked_ip(dns_req[..21], true));

    // domain.policy.ssh_agent
    let flen, fok = knix_ssh_agent::parse_frame_header(0, 0, 0, 1);
    assert(fok && flen == 1);
    let _, fzero = knix_ssh_agent::parse_frame_header(0, 0, 0, 0);
    assert(!fzero);
    assert(knix_ssh_agent::classify_client_message(1, 11) == .Allow);
    assert(knix_ssh_agent::classify_client_message(64, 13) == .Allow);
    assert(knix_ssh_agent::classify_client_message(64, 17) == .RejectFailure);
    assert(knix_ssh_agent::classify_client_message(0, 11) == .ProtocolError);
    assert(knix_ssh_agent::classify_client_message(262145, 11) == .ProtocolError);
    assert(knix_ssh_agent::validate_endpoint("auto", false) && knix_ssh_agent::validate_endpoint("auto", true));
    assert(knix_ssh_agent::validate_endpoint("/tmp/ssh-agent.sock", false));
    assert(!knix_ssh_agent::validate_endpoint("/tmp/../etc/passwd", false));
    assert(knix_ssh_agent::validate_endpoint("\\\\.\\pipe\\openssh-ssh-agent", true));
    assert(!knix_ssh_agent::validate_endpoint("\\\\.\\pipe\\a\\b", true));

    // Round-trip every byte position, including an unaligned last word.
    var words: u8[1025] = [0;1025];
    for i in 256 {
        let value = (i as u32)*0x01010101 ^ 0x71c845fe;
        knix_arm64_user::write_le32(words[..],1+i*4,value);
        assert(knix_arm64_user::read_le32(words[..],1+i*4) == value);
    }
    // The high-byte prefilter must preserve the neighbours of optional ops.
    let samples: u32[5] = [0xd3400000,0xd4400000,0xd503201f,0xd53bd0a3,0xd63bd0a3];
    for w,i in samples { knix_arm64_user::write_le32(words[..],i*4,w); }
    knix_darwin_text::lower_optional_cpu_ops(words[..20]);
    for w,i in samples {
        let expected = if i == 1 || i == 3 { 0 } else { w };
        assert(knix_arm64_user::read_le32(words[..],i*4) == expected);
    }
    // shim.aarch64.user_mode
    assert(knix_arm64_user::classify_insn(0xd4000001) == .LinuxSvc);
    assert(knix_arm64_user::classify_insn(0xd4001001) == .Forbidden); // macOS SVC #0x80
    assert(knix_arm64_user::classify_insn(0xd4000002) == .Forbidden); // HVC #0
    assert(knix_arm64_user::classify_insn(0xd4000003) == .Forbidden); // SMC #0
    assert(knix_arm64_user::classify_insn(0xd69f03e0) == .Forbidden); // ERET
    assert(knix_arm64_user::classify_insn(0xd4296000) == .Forbidden); // reserved BRK #0x4b00
    assert(knix_arm64_user::classify_insn(0xd53bd040) == .ReadTpidrEl0);
    assert(knix_arm64_user::classify_insn(0xd51bd040) == .WriteTpidrEl0);
    assert(knix_arm64_user::classify_insn(0xd503201f) == .Safe);      // NOP
    assert(knix_arm64_user::classify_insn(0xd65f03c0) == .Safe);      // RET
    var a64_seg: u8[8] = [0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6]; // svc #0; ret
    let a64_patched, a64_ok = knix_arm64_user::validate_and_patch_segment(a64_seg[..], 0x100000, 0x101000);
    assert(a64_ok && a64_patched == 1);
    assert(knix_arm64_user::read_le32(a64_seg[..], 0) == 0x14000400); // b +0x1000

    // domain.snapshot.image (KNIXSNAP v1 fail-closed contracts)
    var shdr = knix_snapshot_domain::SnapshotHeader {
        magic: knix_snapshot_domain::SNAPSHOT_MAGIC,
        version: knix_snapshot_domain::SNAPSHOT_VERSION,
        arch: knix_snapshot_domain::SNAPSHOT_ARCH_AARCH64,
        page_size: knix_snapshot_domain::SNAPSHOT_PAGE_SIZE,
        cpu_features_hash: 0x12345678,
        num_procs: 1,
        num_regions: 2,
        num_pages: 4,
        num_fds: 3,
        num_mounts: 1,
        payload_len: 16384,
    };
    assert(knix_snapshot_domain::is_supported_arch(knix_snapshot_domain::SNAPSHOT_ARCH_X86_64));
    assert(knix_snapshot_domain::is_supported_arch(knix_snapshot_domain::SNAPSHOT_ARCH_AARCH64));
    assert(!knix_snapshot_domain::is_supported_arch(0));
    assert(knix_snapshot_domain::validate_header(shdr, knix_snapshot_domain::SNAPSHOT_ARCH_AARCH64, 4096, 0x12345678, 96 + 16384) == .Ok);
    assert(knix_snapshot_domain::validate_header(shdr, knix_snapshot_domain::SNAPSHOT_ARCH_X86_64, 4096, 0x12345678, 96 + 16384) == .ArchMismatch);
    assert(knix_snapshot_domain::validate_header(shdr, knix_snapshot_domain::SNAPSHOT_ARCH_AARCH64, 4096, 0x99999999, 96 + 16384) == .FeatureMismatch);
    assert(knix_snapshot_domain::validate_header(shdr, knix_snapshot_domain::SNAPSHOT_ARCH_AARCH64, 16384, 0x12345678, 96 + 16384) == .BadPageSize);
    assert(knix_snapshot_domain::validate_header(shdr, knix_snapshot_domain::SNAPSHOT_ARCH_AARCH64, 4096, 0x12345678, 96 + 16383) == .BoundsExceeded);
    shdr.magic = 0;
    assert(knix_snapshot_domain::validate_header(shdr, knix_snapshot_domain::SNAPSHOT_ARCH_AARCH64, 4096, 0x12345678, 96 + 16384) == .BadMagic);
    shdr.magic = knix_snapshot_domain::SNAPSHOT_MAGIC;
    shdr.version = 2;
    assert(knix_snapshot_domain::validate_header(shdr, knix_snapshot_domain::SNAPSHOT_ARCH_AARCH64, 4096, 0x12345678, 96 + 16384) == .UnsupportedVersion);
    assert(knix_snapshot_domain::validate_page_entry(0x400000, 5, 0, 4096) == .Ok);
    assert(knix_snapshot_domain::validate_page_entry(0x400001, 5, 0, 4096) == .UnalignedPage);
    assert(knix_snapshot_domain::validate_page_entry(0x1000, 5, 0, 4096) == .BoundsExceeded);
    assert(knix_snapshot_domain::validate_page_entry(0x400000, 8, 0, 4096) == .BoundsExceeded);
    assert(knix_snapshot_domain::validate_page_entry(0x400000, 5, 1, 4096) == .BoundsExceeded);
    assert(knix_snapshot_domain::validate_mount_path("/work/data") == .Ok);
    assert(knix_snapshot_domain::validate_mount_path("relative/path") == .UnsafeMountPath);
    assert(knix_snapshot_domain::validate_mount_path("/work/../etc") == .UnsafeMountPath);
    assert(knix_snapshot_domain::validate_mount_path("/work//etc") == .UnsafeMountPath);
    assert(knix_snapshot_domain::validate_mount_path("/work/\\bad") == .UnsafeMountPath);
    assert(knix_snapshot_domain::validate_fd_kind(knix_snapshot_domain::SNAPSHOT_FD_REGFILE, false) == .Ok);
    assert(knix_snapshot_domain::validate_fd_kind(knix_snapshot_domain::SNAPSHOT_FD_EXTERNAL_SOCKET, false) == .ActiveExternalSocket);
    assert(knix_snapshot_domain::validate_fd_kind(knix_snapshot_domain::SNAPSHOT_FD_STDIO, true) == .ActiveExternalSocket);
    assert(knix_snapshot_domain::validate_fd_kind(9, false) == .BoundsExceeded);
    assert(knix_snapshot_domain::validate_restore_order(true, true) == .Ok);
    assert(knix_snapshot_domain::validate_restore_order(false, true) == .PolicyNotApplied);
    assert(knix_snapshot_domain::validate_restore_order(true, false) == .PolicyNotApplied);
    var d1: u8[32] = [0xab; 32];
    var d2: u8[32] = [0xab; 32];
    assert(knix_snapshot_domain::const_time_digest_eq(d1, d2));
    d2[31] = 0xac;
    assert(!knix_snapshot_domain::const_time_digest_eq(d1, d2));
    assert(knix_program_budget::parse("64") == 64 * knix_program_budget::MIB);
    assert(knix_program_budget::parse("512") == 512 * knix_program_budget::MIB);
    assert(knix_program_budget::parse("63") == 0);
    assert(knix_program_budget::parse("513") == 0);
    assert(knix_program_budget::parse("") == 0);
    let root_ns = knix_pid_ns::Scope {};
    let ns1 = knix_pid_ns::child(root_ns, 1, 7, true);
    assert(knix_pid_ns::visible(ns1, 7) == 1 && knix_pid_ns::visible(ns1, 9) == 9);
    let ns2 = knix_pid_ns::child(ns1, 7, 9, false);
    assert(ns2.parent == 1 && knix_pid_ns::inode(ns1) == 0x200000007);
    var sv = knix_execution::SharedViews {};
    sv.entries.push(knix_execution::SharedView { start: 0x10000, end: 0x14000, writable: false, video_slot: 0, requested_end: 0x13000 });
    assert(!knix_execution::allows_shared_protection(sv, 0x10000, 0x11000, true, false));
    assert(!knix_execution::allows_shared_protection(sv, 0x10000, 0x11000, false, true));
    assert(knix_execution::allows_shared_protection(sv, 0x20000, 0x21000, true, true));
    assert(knix_execution::shared_unmap_end(sv, 0x10000, 0x13000, 0x12000) == 0x14000);
    knix_execution::remove_shared(sv, 0x11000, 0x12000);
    assert(sv.entries.len == 2);
    knix_execution::remove_shared(sv, 0x10000, 0x15000);
    assert(sv.entries.len == 0);
    assert(knix_net_policy::wsapoll_revents_to_linux(0) == 0);
    assert(knix_net_policy::wsapoll_revents_to_linux(0x0100) == 0x041);
    assert(knix_net_policy::wsapoll_revents_to_linux(0x0010) == 0x104);
    assert(knix_net_policy::wsapoll_revents_to_linux(0x0001) == 0x008);
    assert(knix_net_policy::wsapoll_revents_to_linux(0x0002) == (0x041 | 0x010 | 0x2000));
    assert(knix_net_policy::wsapoll_revents_to_linux(0x0004) == 0x020);

    // knix_filter (BPF syscall filter domain)
    var fstore = knix_filter::Store {};
    let bad_empty: u64[0] = [];
    assert(!knix_filter::valid(bad_empty[..]));
    let bad_op: u64[2] = [0x0000000000000099, ((knix_filter::ALLOW as u64) << 32) | 0x06];
    assert(!knix_filter::valid(bad_op[..]));
    let bad_ld: u64[2] = [(8 << 32) | 0x20, ((knix_filter::ALLOW as u64) << 32) | 0x06];
    assert(!knix_filter::valid(bad_ld[..]));
    let bad_ja: u64[2] = [(5 << 32) | 0x05, ((knix_filter::ALLOW as u64) << 32) | 0x06];
    assert(!knix_filter::valid(bad_ja[..]));
    let bad_jeq: u64[2] = [(1 << 16) | 0x15, ((knix_filter::ALLOW as u64) << 32) | 0x06];
    assert(!knix_filter::valid(bad_jeq[..]));
    let bad_ret: u64[1] = [(0x12340000 << 32) | 0x06];
    assert(!knix_filter::valid(bad_ret[..]));
    assert(knix_filter::append_filter(fstore, 0, bad_op[..]) == -22);
    // Program 1: check arch (4), nr (0), arg0 (16), ALU ops (0x00/0x54/0x44/0xa4), jumps (0x05/0x15/0x25/0x35/0x45) -> ERRNO(1) on nr==99, else ALLOW
    let p1: u64[13] = [
        (4 << 32) | 0x20,                                    // ld arch
        ((0xc00000b7 as u64) << 32) | (0 << 16) | (10 << 24) | 0x15,  // jeq AARCH64 ? +0 : +10 (KILL)
        (16 << 32) | 0x20,                                   // ld arg0 low
        (0xff << 32) | 0x54,                                 // and 0xff
        (0x01 << 32) | 0x44,                                 // or 0x01
        (0x02 << 32) | 0xa4,                                 // xor 0x02
        (1 << 32) | (0 << 16) | (0 << 24) | 0x45,            // jset 1 -> +0
        (0 << 32) | 0x00,                                    // ld #0
        (0 << 32) | 0x05,                                    // ja +0
        (0 << 32) | 0x20,                                    // ld nr
        (99 << 32) | (1 << 16) | (0 << 24) | 0x15,           // jeq 99 ? +1 (ERRNO) : +0 (ALLOW)
        ((knix_filter::ALLOW as u64) << 32) | 0x06,
        (((knix_filter::ERRNO | 1) as u64) << 32) | 0x06,
    ];
    let h1 = knix_filter::append_filter(fstore, 0, p1[..]);
    assert(h1 == 1 && knix_filter::ancestor(fstore, 0, h1) && knix_filter::ancestor(fstore, 1, h1) && !knix_filter::ancestor(fstore, 2, h1));
    let fargs: u64[6] = [42, 0, 0, 0, 0, 0];
    assert(knix_filter::decide(fstore, h1, 10, fargs[..]) == knix_filter::ALLOW);
    assert(knix_filter::decide(fstore, h1, 99, fargs[..]) == (knix_filter::ERRNO | 1));
    // Program 2 stacked on h1: TRAP on nr > 50, KILL on nr >= 200
    let p2: u64[6] = [
        (0 << 32) | 0x20,
        (200 << 32) | (3 << 16) | (0 << 24) | 0x35, // jge 200 -> KILL
        (50 << 32) | (1 << 16) | (0 << 24) | 0x25,  // jgt 50 -> TRAP
        ((knix_filter::ALLOW as u64) << 32) | 0x06,
        ((knix_filter::TRAP as u64) << 32) | 0x06,
        ((knix_filter::KILL as u64) << 32) | 0x06,
    ];
    let h2 = knix_filter::append_filter(fstore, h1, p2[..]);
    assert(h2 == 2 && knix_filter::ancestor(fstore, 1, h2));
    assert(knix_filter::decide(fstore, h2, 10, fargs[..]) == knix_filter::ALLOW);
    assert(knix_filter::decide(fstore, h2, 99, fargs[..]) == knix_filter::TRAP);
    assert(knix_filter::decide(fstore, h2, 200, fargs[..]) == knix_filter::KILL);

    // knix_user_ns (user namespace mapping & capability restriction domain)
    var ur = knix_user_ns::Rights { effective: knix_user_ns::MAPPING_RIGHTS, permitted: knix_user_ns::MAPPING_RIGHTS };
    assert(!knix_user_ns::restrict(ur, knix_user_ns::MAP_UID, 0));
    assert(knix_user_ns::restrict(ur, knix_user_ns::MAP_UID | knix_user_ns::MAP_GID, knix_user_ns::MAPPING_RIGHTS));
    var us = knix_user_ns::Scope { owner: 42, depth: 1, outer_uid: 1000, outer_gid: 1000 };
    assert(knix_user_ns::inode(us) > 0x100000000);
    let nonroot = knix_policy::launch_credentials(knix_policy::Identity { uid: 1000, gid: 1000 });
    assert(!knix_user_ns::eligible(us, nonroot));
    assert(knix_user_ns::visible(us).user.effective == knix_user_ns::OVERFLOW);
    assert(knix_user_ns::file("/proc/self/uid_map") == .UserMap);
    assert(knix_user_ns::file("/proc/self/gid_map") == .GroupMap);
    assert(knix_user_ns::file("/proc/self/setgroups") == .SetGroups);
    assert(knix_user_ns::file("/proc/self/other") == .None);
    assert(knix_user_ns::write(us, 99, ur, .SetGroups, "deny\n") == -1);
    assert(knix_user_ns::write(us, 42, ur, .SetGroups, "allow\n") == 6);
    assert(knix_user_ns::write(us, 42, ur, .SetGroups, "bad\n") == -22);
    assert(knix_user_ns::write(us, 42, ur, .GroupMap, "0 1000 1\n") == -1);
    assert(knix_user_ns::write(us, 42, ur, .SetGroups, "deny\n") == 5);
    assert(knix_user_ns::write(us, 42, ur, .SetGroups, "allow\n") == -1);
    assert(knix_user_ns::write(us, 42, ur, .UserMap, "0 999 1\n") == -1);
    assert(knix_user_ns::write(us, 42, ur, .UserMap, "0 1000 0\n") == -22);
    assert(knix_user_ns::write(us, 42, ur, .UserMap, "0 1000 1\n") == 9);
    assert(knix_user_ns::write(us, 42, ur, .UserMap, "0 1000 1\n") == -1);
    assert(knix_user_ns::write(us, 42, ur, .GroupMap, "0 1000 1\n") == 9);
    assert(knix_user_ns::write(us, 42, ur, .SetGroups, "deny\n") == -1);
    assert(knix_user_ns::eligible(us, nonroot) && knix_user_ns::visible(us).user.effective == 0);

    // knix_net_policy DNS reply inspection (A + AAAA + pointer compression + blocked private)
    // Header(12) + Q: 1 'a' 0 QTYPE=1 QCLASS=1 (7) + A1(ptr 0xc00c, type=1, class=1, ttl=60, rdlen=4, 10.0.0.1)
    let dns_v4_priv: u8[35] = [
        0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
        1, 97, 0, 0, 1, 0, 1,
        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1,
    ];
    assert(knix_net_policy::dns_reply_has_blocked_ip(dns_v4_priv[..], true));
    assert(!knix_net_policy::dns_reply_has_blocked_ip(dns_v4_priv[..], false));
    // AAAA ::1 (loopback)
    let dns_v6_priv: u8[47] = [
        0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
        1, 97, 0, 0, 28, 0, 1,
        0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ];
    assert(knix_net_policy::dns_reply_has_blocked_ip(dns_v6_priv[..], true));
    assert(!knix_net_policy::dns_reply_has_blocked_ip(dns_v6_priv[..], false));
    // Public IPv4 93.184.216.34
    let dns_v4_pub: u8[35] = [
        0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
        1, 97, 0, 0, 1, 0, 1,
        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34,
    ];
    assert(!knix_net_policy::dns_reply_has_blocked_ip(dns_v4_pub[..], true));
}
