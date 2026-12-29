import knix_core;
import knix_core.application.file_snapshots;
import knix_core.application.inspect;
import knix_core.application.diagnostics;
import knix_core.application.net_config;
import knix_core.application.program_image;
import knix_core.application.resource_limit_calls;
import knix_core.application.windows_admission;
import knix_core.application.windows_exec;
import knix_core.application.windows_directory_grants;
import knix_core.application.windows_net;
import knix_core.application.windows_run;
import knix_core.application.windows_sfi;
import knix_core.application.worker_proto;
import knix_core.domain.execution.address_space;
import knix_core.domain.policy.identity;
import knix_core.domain.resources.ro_mounts;
import knix_core.domain.resources.virtual_files;
import knix_core.domain.resources.workspace;
import knix_core.platform.windows_admission;
import knix_core.platform.windows_api;
import knix_core.platform.windows_terminal_transport;
import knix_core.platform.windows_workspace_transport;
import knix_core.shim.elf64;
import knix_core.shim.initial_stack;
import std;
import os;
import kcli;

let REPLY_WORDS: i64 = knix_windows_admission::REPLY_WORDS;
let ADMISSION_TIMEOUT_MS: u32 = 5000;
let USAGE: const u8[:] = "Usage: knix inspect [--json] ELF\n       knix version --json\n       knix doctor --json\n       knix admit ELF\n       knix run [--tty | --stdin HOST_FILE] [--uid UID] [--gid GID] [--cwd GUEST_DIR] [--env KEY=VAL]... [--ro GUEST_PATH HOST_FILE]... [--ro-dir GUEST_DIR HOST_DIR]... [--rw-dir GUEST_DIR HOST_DIR]... [--rw HOST_DIRECTORY | --rw-exclusive HOST_DIRECTORY] [--net offline|loopback|online] [--block-private] [--egress-allow-domains CSV] [--egress-deny-domains CSV] [--ssh-agent [auto|PIPE]] [--timeout MS | --no-timeout] [--output-limit MB] [--mem-limit MB] [--max-fds N] [--max-procs N] [--rlimit-nice N] [--rlimit-rtprio N] [--sched-deadline] -- ELF [ARG ...]\n";

fn worker() -> i64 {
    var executable = knix_windows_exec::Executable {};
    var packed: u8[>..] = [];
    var snapshots: u8[>..] = [];
    var packed_env: u8[>..] = [];
    var initial_cwd: u8[>..] = [];
    var terminal = knix_terminal_transport::Handles {};
    var workspace = knix_workspace_transport::Events {};
    var identity: u64 = 0;
    var scheduling: u64 = 0;
    var worker_timeout_ms: u64 = 4000;
    var output_limit: u64 = knix_windows_admission::OUTPUT_LIMIT;
    if !knix_windows_admission::worker_read_input(knix_windows_exec::MAX_PROGRAM_BYTES, knix_stack::MAX_ARG_BYTES,
                                                   knix_file_snapshots::MAX_PACKET_BYTES, executable.image, packed, snapshots,
                                                   packed_env, initial_cwd, terminal, workspace, identity, scheduling,
                                                   worker_timeout_ms, output_limit) { return 125; }
    var reply: u64[REPLY_WORDS] = [0; REPLY_WORDS];
    if packed.len == 0 { knix_windows_image::inspect_static_image(executable.image[..], reply[..]); }
    else {
        var files = knix_resources::VirtualFiles {};
        var input_size: i64 = -1;
        if !knix_file_snapshots::unpack(snapshots[..], files, input_size) { return 125; }
        let start = if input_size >= 0 { knix_file_snapshots::RECORD_BYTES } else { 0 };
        let end = if input_size >= 0 { start + input_size } else { 0 };
        let guest = knix_policy::Identity { knix_workspace_transport::owner(identity), knix_workspace_transport::group(identity) };
        let grant, valid = knix_limit_calls::unpack_grant(scheduling);
        if !valid { return 125; }
        knix_windows_run::execute(executable, packed[..], files, snapshots[start..end], input_size >= 0,
                                  terminal, workspace, guest, grant, reply[..],
                                  packed_env[..], initial_cwd[..], worker_timeout_ms, output_limit);
    }
    return if knix_windows_admission::worker_reply(reply[..]) { 0 } else { 125 };
}

fn inspect_or_admit(path: const u8[:], inspecting: bool, structured: bool = false) -> i64 {
    if inspecting {
        // Only ELF metadata is read here. Admission and execution keep their own budgets.
        let limit: i64 = knix_windows_exec::MAX_PROGRAM_BYTES;
        var size: i64 = 0;
        let file = knix_windows_admission::open_image(path, limit, size);
        if file == knix_windows_admission::INVALID_HANDLE { return knix_inspect::read_failed(structured); }
        defer knix_win::close_handle(file);
        let read = fn[file: u64, size: i64](offset: i64, out: u8[:]) -> bool {
            return knix_windows_admission::read_image_range(file, size, offset, out);
        };
        return knix_inspect::inspect_reader(size, read, structured, limit);
    }
    var image: u8[>..] = [];
    if !knix_windows_admission::read_image(path, knix_execution::MAX_IMAGE_BYTES, image) {
        write_stderr("knix: cannot read ELF image\n");
        return 126;
    }
    var reply: u64[REPLY_WORDS] = [0; REPLY_WORDS];
    let status, step = knix_windows_admission::admit(image, reply[..], ADMISSION_TIMEOUT_MS);
    if status != 0 {
        write_stderr(str("knix: ", step, " failed (error ", status, ")\n"));
        return 125;
    }
    if reply[0] != 0 {
        write_stderr(str("knix: ", knix_windows_image::reason(reply[0] as i64), "\n"));
        return 126;
    }
    print(str("Windows worker admitted static x86-64 ELF layout entry=", reply[1],
              " segments=", reply[2], " mapped_bytes=", reply[3]));
    return 0;
}

fn relay_output(output: const u8[:]) -> const u8[:] {
    let header = knix_windows_admission::OUTPUT_HEADER_SIZE as i64;
    var offset: i64 = 0;
    while offset < output.len {
        if output.len - offset < header { return "invalid guest output records"; }
        let fd = knix_elf::le64(output, offset);
        let size = knix_elf::le64(output, offset + 8);
        if (fd != 1 && fd != 2) || size == 0 || size > ((output.len - offset - header) as u64) {
            return "invalid guest output records";
        }
        offset += header + (size as i64);
    }
    offset = 0;
    while offset < output.len {
        let fd = knix_elf::le64(output, offset);
        let begin = offset + header;
        offset = begin + (knix_elf::le64(output, offset + 8) as i64);
        if !knix_windows_admission::relay_stream(fd, output[begin..offset]) { return "cannot write guest output"; }
    }
    return "";
}

fn run(argv: u8[:][:], inputs: u8[:][:], ro_dirs: u8[:][:], rw_dirs: u8[:][:], stdin_path: const u8[:], live: bool,
       workspace: const u8[:], identity: knix_policy::Identity, scheduling: knix_limit_calls::SchedulingGrant,
       env_vars: u8[:][:] = [], initial_cwd: const u8[:] = "", exclusive_workspace: bool = false,
       net_cfg: knix_net_config::NetConfig = knix_net_config::NetConfig {}) -> i64 {
    var image: u8[>..] = [];
    if !knix_windows_admission::read_image(argv[0], knix_windows_exec::MAX_PROGRAM_BYTES, image) {
        write_stderr("knix: cannot read ELF image\n");
        return 126;
    }
    var ro_mounts = knix_ro_mounts::RoMounts {};
    var dirs: u8[:][>..] = [];
    var writable: u64 = 0;
    if !knix_windows_grants::prepare(ro_mounts, dirs, ro_dirs, rw_dirs, workspace.len != 0, writable) {
        write_stderr("knix: invalid directory mount\n");
        return 126;
    }
    var packed: u8[>..] = [];
    knix_windows_grants::guest_executable(argv[0], dirs[..], packed);
    packed.push(0);
    for arg in argv[1..] {
        packed.append(arg);
        packed.push(0);
    }
    var packed_env: u8[>..] = [];
    for item in env_vars {
        packed_env.append(item);
        packed_env.push(0);
    }
    if net_cfg.ssh_agent_enabled && net_cfg.mode == .Online {
        packed_env.append("SSH_AUTH_SOCK=/run/krun-agent/ssh-agent.sock");
        packed_env.push(0);
    }
    if packed.len > knix_stack::MAX_ARG_BYTES || packed_env.len > knix_stack::MAX_ARG_BYTES ||
       knix_stack::stack_size(argv) == 0 {
        write_stderr("knix: guest arguments exceed the initial stack limits\n");
        return 126;
    }
    var files = knix_resources::VirtualFiles {};
    var contents: u8[>..] = [];
    for i in inputs.len / 2 {
        let guest = inputs[i * 2];
        let host = inputs[i * 2 + 1];
        if guest.len == 0 || guest[0] != 47 || (workspace.len != 0 && knix_workspace::mount_member(guest) >= 0) ||
           knix_ro_mounts::conflicts_with_file(ro_mounts, guest) ||
           !knix_windows_admission::read_image(host, knix_resources::remaining_bytes(files), contents) ||
           !knix_resources::add_file(files, guest, contents[..]) {
            write_stderr("knix: invalid read-only file grant\n");
            return 126;
        }
    }
    var stdin_bytes: u8[>..] = [];
    let stdin_granted = stdin_path.len != 0;
    if stdin_granted && !knix_windows_admission::read_image(stdin_path, knix_resources::remaining_bytes(files), stdin_bytes) {
        write_stderr("knix: invalid standard input grant\n");
        return 126;
    }
    var snapshots: u8[>..] = [];
    knix_file_snapshots::pack(files, stdin_bytes[..], stdin_granted, snapshots);
    var reply: u64[REPLY_WORDS] = [0; REPLY_WORDS];
    var output: u8[>..] = [];
    let owners = knix_workspace_transport::owners(identity.uid, identity.gid);
    let worker_timeout_ms: u64 = if scheduling.unbounded_timeout { 259_290_000 }
                                 else { knix_limit_calls::timeout_ms(scheduling, 4000) as u64 };
    let host_timeout_ms = (worker_timeout_ms + 1000) as u32;
    let output_limit = knix_limit_calls::output_bytes(scheduling);
    var net_broker = knix_windows_net::HostNetBroker { cfg: net_cfg };
    defer knix_windows_net::close_all_host(net_broker);
    let net_active = net_cfg.mode != .Offline || net_cfg.ssh_agent_enabled;
    let serve_net = fn[net_broker: knix_windows_net::HostNetBroker&](link: knix_workspace_transport::Link) -> bool {
        return knix_windows_net::serve_host(net_broker, link);
    };
    let status, step = knix_windows_admission::run_with_net(image[..], packed[..], snapshots[..], reply[..], output, host_timeout_ms,
                                                            live, workspace, owners, knix_limit_calls::pack_grant(scheduling),
                                                            net_active, serve_net, dirs[..],
                                                            packed_env[..], initial_cwd, worker_timeout_ms, output_limit, exclusive_workspace, writable);
    if status == knix_windows_admission::WORKSPACE_BUSY {
        write_stderr(str("knix: ", step, "\n"));
        return 126;
    }
    if status != 0 {
        write_stderr(str("knix: ", step, " failed (error ", status, ")\n"));
        return 125;
    }
    if reply[0] != 0 {
        let message = if reply[0] == knix_windows_exec::UNSUPPORTED_CODE { "ELF code is outside the Windows execution subset" }
                      else if reply[0] == knix_windows_exec::INVALID_ARGUMENTS { "invalid guest arguments" }
                      else { knix_program::reason(reply[0] as i64) };
        write_stderr(str("knix: ", message, "\n"));
        return 126;
    }
    if reply[3] != 0 {
        write_stderr(str("knix: ", knix_windows_run::failure_reason(reply[3]), " failed\n"));
        return 125;
    }
    let output_error = relay_output(output[..]);
    if output_error.len != 0 {
        write_stderr(str("knix: ", output_error, "\n"));
        return 125;
    }
    return reply[1] as i64;
}

fn win_pipe_read_exact(handle: u64, out: u8[:]) -> bool {
    var off: i64 = 0;
    while off < out.len {
        let chunk = min(65536, out.len - off) as u32;
        var got: u32 = 0;
        if knix_win::read_bytes(handle, out[off], chunk, got, 0) == 0 || got == 0 { return false; }
        off += got;
    }
    return true;
}

fn win_pipe_write_all(handle: u64, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let chunk = min(65536, data.len - off) as u32;
        var put: u32 = 0;
        if knix_win::write_bytes(handle, data[off], chunk, put, 0) == 0 || put == 0 { return false; }
        off += put;
    }
    return true;
}

fn split_output_records(output: const u8[:], out_buf: u8[>..]&, err_buf: u8[>..]&) -> const u8[:] {
    let header = knix_windows_admission::OUTPUT_HEADER_SIZE as i64;
    var offset: i64 = 0;
    while offset < output.len {
        if output.len - offset < header { return "invalid guest output records"; }
        let fd = knix_elf::le64(output, offset);
        let size = knix_elf::le64(output, offset + 8);
        if (fd != 1 && fd != 2) || size == 0 || size > ((output.len - offset - header) as u64) {
            return "invalid guest output records";
        }
        let begin = offset + header;
        offset = begin + (size as i64);
        if fd == 1 { out_buf.append(output[begin..offset]); }
        else { err_buf.append(output[begin..offset]); }
    }
    return "";
}

fn worker_loop() -> i64 {
    if !knix_windows_admission::appcontainer_token(knix_win::current_process(), 0) { return 125; }
    let stdin_h = knix_win::standard_handle(-10);
    if !knix_windows_sfi::open_persistent() { return 125; }
    defer knix_windows_sfi::close_persistent();
    let persistent_output = knix_windows_admission::worker_output(false, true, knix_windows_admission::OUTPUT_LIMIT);
    defer { if persistent_output != 0 { knix_win::unmap_view(persistent_output); } }
    var cached_image: u8[>..] = [];
    var cached_plan_ready = false;
    var cached_program = knix_program::ProgramImage {};
    var cached_ranges: u64[..66] = [];
    var packed: u8[>..] = [];
    var snapshots: u8[>..] = [];
    var packed_env: u8[>..] = [];
    var initial_cwd: u8[>..] = [];
    var raw_hdr: u8[112] = [0; 112];
    var header: u64[14] = [0; 14];
    while true {
        if !win_pipe_read_exact(stdin_h, raw_hdr[..]) {
            return 0;
        }
        for i in 14 { header[i] = knix_elf::le64(raw_hdr[..], i * 8); }
        let size = header[1];
        let args_size = header[2];
        let files_size = header[3];
        let rep_done_ev = header[4];
        let ws_req = header[6];
        let ws_rep = header[7];
        let identity = header[8];
        let scheduling = header[9];
        let env_size = header[10];
        let cwd_size = header[11];
        let worker_timeout_ms = header[12];
        let output_limit = header[13];
        if header[0] != knix_windows_admission::PROTOCOL_VERSION || rep_done_ev == 0 ||
           (ws_req == 0) != (ws_rep == 0) ||
           size > (knix_windows_exec::MAX_PROGRAM_BYTES as u64) ||
           args_size == 0 || args_size > (knix_stack::MAX_ARG_BYTES as u64) ||
           files_size > (knix_file_snapshots::MAX_PACKET_BYTES as u64) ||
           env_size > (knix_stack::MAX_ARG_BYTES as u64) || cwd_size > 4096 ||
           worker_timeout_ms < 100 || worker_timeout_ms > 259_290_000 ||
           output_limit < 1024 * 1024 || output_limit > knix_windows_admission::MAX_OUTPUT_LIMIT {
            return 125;
        }
        if size > 0 {
            cached_plan_ready = false;
            knix_windows_sfi::flush_cache();
            cached_image.resize(size as i64, 0);
            if !win_pipe_read_exact(stdin_h, cached_image[..]) { return 125; }
        } else if cached_image.len == 0 {
            return 125;
        }
        packed.resize(args_size as i64, 0);
        if !win_pipe_read_exact(stdin_h, packed[..]) { return 125; }
        snapshots.resize(files_size as i64, 0);
        if files_size > 0 && !win_pipe_read_exact(stdin_h, snapshots[..]) { return 125; }
        packed_env.resize(env_size as i64, 0);
        if env_size > 0 && !win_pipe_read_exact(stdin_h, packed_env[..]) { return 125; }
        initial_cwd.resize(cwd_size as i64, 0);
        if cwd_size > 0 && !win_pipe_read_exact(stdin_h, initial_cwd[..]) { return 125; }

        var executable = knix_windows_exec::Executable {};
        let use_cached_plan = cached_plan_ready && !knix_windows_sfi::g_code.time_slicing;
        if use_cached_plan {
            executable.program = cached_program;
            executable.ranges = cached_ranges;
        } else {
            knix_windows_sfi::flush_cache();
            executable.image.append(cached_image[..]);
        }
        var files = knix_resources::VirtualFiles {};
        var input_size: i64 = -1;
        var reply: u64[REPLY_WORDS] = [0; REPLY_WORDS];
        let guest = knix_policy::Identity { knix_workspace_transport::owner(identity), knix_workspace_transport::group(identity) };
        let grant, valid = knix_limit_calls::unpack_grant(scheduling);
        if !knix_file_snapshots::unpack(snapshots[..], files, input_size) || !valid {
            return 125;
        }
        let start = if input_size >= 0 { knix_file_snapshots::RECORD_BYTES } else { 0 };
        let end = if input_size >= 0 { start + input_size } else { 0 };
        let workspace = knix_workspace_transport::Events { ws_req, ws_rep };
        let terminal = knix_terminal_transport::Handles {};
        let pre_out: u64 = if output_limit == knix_windows_admission::OUTPUT_LIMIT { persistent_output } else { 0 };
        let backing: const u8[:] = if use_cached_plan { cached_image[..] } else { "" };
        knix_windows_run::execute(executable, packed[..], files, snapshots[start..end], input_size >= 0,
                                  terminal, workspace, guest, grant, reply[..],
                                  packed_env[..], initial_cwd[..], worker_timeout_ms, output_limit,
                                  pre_out, use_cached_plan, backing);
        if reply[0] == 0 && reply[3] == 0 && !knix_windows_run::g_code_mutated &&
           !knix_windows_sfi::g_code.time_slicing &&
           executable.program.main_segment_count == executable.program.plan.segments.len {
            cached_program = executable.program;
            cached_ranges = executable.ranges;
            cached_plan_ready = true;
        } else {
            cached_plan_ready = false;
            knix_windows_sfi::flush_cache();
        }
        if !knix_windows_admission::worker_reply(reply[..]) { return 125; }
        if knix_win::signal_event(rep_done_ev) == 0 { return 125; }
    }
    return 0;
}

fn run_windows_worker() -> i64 {
    let stdin_h = knix_win::standard_handle(-10);
    let stdout_h = knix_win::standard_handle(-11);
    var ac = knix_windows_admission::AppContainerEnv {};
    let ac_err, ac_step = knix_windows_admission::create_appcontainer_env(ac);
    if ac_err != 0 {
        write_stderr(str("knix: ", ac_step, " failed (error ", ac_err, ")\n"));
        return 125;
    }
    defer knix_windows_admission::destroy_appcontainer_env(ac);
    var pac = knix_windows_admission::PersistentAppContainer {};
    defer knix_windows_admission::destroy_persistent_ac(pac);
    // Pre-warm the persistent AppContainer child before emitting KNIXW1 so the first warm exec runs hot.
    let _ = knix_windows_admission::start_persistent_ac(ac, pac);
    if !win_pipe_write_all(stdout_h, "KNIXW1\n") { return 1; }

    var hdr: u8[4] = [0; 4];
    var payload: u8[>..] = [];
    var req = knix_worker_proto::WorkerRequest {};
    var cached_path: u8[>..] = [];
    var cached_meta: u32[6] = [0; 6];
    var cached_image: u8[>..] = [];
    var image_gen: u64 = 1;
    var out_buf: u8[>..] = [];
    var err_buf: u8[>..] = [];
    var resp: u8[>..] = [];
    var packed: u8[>..] = [];
    var packed_env: u8[>..] = [];
    var snapshots: u8[>..] = [];
    var raw_output: u8[>..] = [];

    while win_pipe_read_exact(stdin_h, hdr[..]) {
        var hp: i64 = 0;
        let flen_u, hok = knix_worker_proto::read_be32(hdr[..], hp);
        let flen: i64 = flen_u;
        if !hok || flen <= 0 || flen > knix_worker_proto::MAX_FRAME_BYTES { break; }
        payload.resize(flen, 0);
        if !win_pipe_read_exact(stdin_h, payload[..]) { break; }
        out_buf.clear();
        err_buf.clear();
        if !knix_worker_proto::decode_request(payload[..], req) {
            knix_worker_proto::encode_response(126, "", "knix: malformed worker request\n", resp);
            if !win_pipe_write_all(stdout_h, resp[..]) { break; }
            continue;
        }
        let elf_view = if req.elf_path.len > 0 { knix_worker_proto::view(payload[..], req.elf_path) }
                       else { knix_worker_proto::view(payload[..], req.argv[0]) };
        var img_changed = false;
        if !knix_windows_admission::read_image_cached(elf_view, knix_windows_exec::MAX_PROGRAM_BYTES,
                                                      cached_path, cached_meta, cached_image, img_changed) {
            knix_worker_proto::encode_response(126, "", "knix: cannot read ELF image\n", resp);
            if !win_pipe_write_all(stdout_h, resp[..]) { break; }
            continue;
        }
        if img_changed { image_gen += 1; }
        var argv_s: u8[:][>..] = [];
        packed.clear();
        for sp in req.argv {
            let v = payload[sp.off..(sp.off + sp.len)];
            argv_s.push(v);
            packed.append(v);
            packed.push(0);
        }
        var net_cfg = knix_net_config::NetConfig {};
        if req.net_mode == 1 { net_cfg.mode = .Loopback; }
        else if req.net_mode == 2 { net_cfg.mode = .Online; }
        net_cfg.block_private = (req.flags & knix_worker_proto::FLAG_BLOCK_PRIVATE) != 0;
        if req.allow_csv.len > 0 {
            let pair: const u8[:][2] = ["--egress-allow-domains", knix_worker_proto::view(payload[..], req.allow_csv)];
            var pi: i64 = 0;
            let _ = knix_net_config::parse_net_option(net_cfg, pair[..], pi, true);
        }
        if req.deny_csv.len > 0 {
            let pair: const u8[:][2] = ["--egress-deny-domains", knix_worker_proto::view(payload[..], req.deny_csv)];
            var pi: i64 = 0;
            let _ = knix_net_config::parse_net_option(net_cfg, pair[..], pi, true);
        }
        if (req.flags & knix_worker_proto::FLAG_SSH_ENABLED) != 0 && req.ssh_endpoint.len > 0 {
            let pair: const u8[:][2] = ["--ssh-agent", knix_worker_proto::view(payload[..], req.ssh_endpoint)];
            var pi: i64 = 0;
            let _ = knix_net_config::parse_net_option(net_cfg, pair[..], pi, true);
        }
        packed_env.clear();
        for sp in req.env {
            packed_env.append(knix_worker_proto::view(payload[..], sp));
            packed_env.push(0);
        }
        if net_cfg.ssh_agent_enabled && net_cfg.mode == .Online {
            packed_env.append("SSH_AUTH_SOCK=/run/krun-agent/ssh-agent.sock");
            packed_env.push(0);
        }
        if packed.len > knix_stack::MAX_ARG_BYTES || packed_env.len > knix_stack::MAX_ARG_BYTES ||
           knix_stack::stack_size(argv_s[..]) == 0 {
            knix_worker_proto::encode_response(126, "", "knix: guest arguments exceed the initial stack limits\n", resp);
            if !win_pipe_write_all(stdout_h, resp[..]) { break; }
            continue;
        }
        var ro_dirs: u8[:][>..] = [];
        var rw_dirs: u8[:][>..] = [];
        for span in req.ro_dirs { ro_dirs.push(payload[span.off..span.off + span.len]); }
        for span in req.rw_dirs { rw_dirs.push(payload[span.off..span.off + span.len]); }
        let workspace: const u8[:] = "";
        var ro_mounts = knix_ro_mounts::RoMounts {};
        var dirs: u8[:][>..] = [];
        var writable: u64 = 0;
        if !knix_windows_grants::prepare(ro_mounts, dirs, ro_dirs[..], rw_dirs[..], false, writable) {
            knix_worker_proto::encode_response(126, "", "knix: invalid directory mount\n", resp);
            if !win_pipe_write_all(stdout_h, resp[..]) { break; }
            continue;
        }
        var files = knix_resources::VirtualFiles {};
        let stdin_granted = (req.flags & knix_worker_proto::FLAG_HAS_STDIN) != 0;
        let stdin_view = knix_worker_proto::view(payload[..], req.stdin_bytes);
        snapshots.clear();
        knix_file_snapshots::pack(files, stdin_view, stdin_granted, snapshots);

        var sched = knix_limit_calls::SchedulingGrant {};
        if req.timeout_ms == 0 { sched.unbounded_timeout = true; }
        else { let _ = knix_limit_calls::grant_option(sched, "--timeout", str(req.timeout_ms)[..]); }
        if req.mem_limit_mb > 0 { let _ = knix_limit_calls::grant_option(sched, "--mem-limit", str(req.mem_limit_mb)[..]); }
        if req.max_procs > 0 { let _ = knix_limit_calls::grant_option(sched, "--max-procs", str(req.max_procs)[..]); }
        if req.output_limit_mb > 0 { let _ = knix_limit_calls::grant_option(sched, "--output-limit", str(req.output_limit_mb)[..]); }

        var reply: u64[REPLY_WORDS] = [0; REPLY_WORDS];
        raw_output.clear();
        let owners = knix_workspace_transport::owners(req.uid, req.gid);
        let worker_timeout_ms: u64 = if sched.unbounded_timeout { 259_290_000 }
                                     else { knix_limit_calls::timeout_ms(sched, 4000) as u64 };
        let host_timeout_ms = (worker_timeout_ms + 1000) as u32;
        let output_limit = knix_limit_calls::output_bytes(sched);
        let cwd_view = knix_worker_proto::view(payload[..], req.cwd);
        let excl = (req.flags & knix_worker_proto::FLAG_EXCLUSIVE) != 0;

        var net_broker = knix_windows_net::HostNetBroker { cfg: net_cfg };
        defer knix_windows_net::close_all_host(net_broker);
        let net_active = net_cfg.mode != .Offline || net_cfg.ssh_agent_enabled;
        let serve_net = fn[net_broker: knix_windows_net::HostNetBroker&](link: knix_workspace_transport::Link) -> bool {
            return knix_windows_net::serve_host(net_broker, link);
        };
        let status, step = knix_windows_admission::run_with_persistent_ac(ac, pac, cached_image[..], image_gen, packed[..], snapshots[..], reply[..], raw_output,
                                                                          host_timeout_ms, workspace, owners, knix_limit_calls::pack_grant(sched),
                                                                          net_active, serve_net, dirs[..], packed_env[..], cwd_view,
                                                                          worker_timeout_ms, output_limit, excl, writable, stdin_h);
        var exit_code: i32 = 0;
        if status == knix_windows_admission::WORKSPACE_BUSY {
            err_buf.append(str("knix: ", step, "\n")[..]);
            exit_code = 126;
        } else if status != 0 {
            err_buf.append(str("knix: ", step, " failed (error ", status, ")\n")[..]);
            exit_code = 125;
        } else if reply[0] != 0 {
            let message = if reply[0] == knix_windows_exec::UNSUPPORTED_CODE { "ELF code is outside the Windows execution subset" }
                          else if reply[0] == knix_windows_exec::INVALID_ARGUMENTS { "invalid guest arguments" }
                          else { knix_program::reason(reply[0] as i64) };
            err_buf.append(str("knix: ", message, "\n")[..]);
            exit_code = 126;
        } else if reply[3] != 0 {
            err_buf.append(str("knix: ", knix_windows_run::failure_reason(reply[3]), " failed\n")[..]);
            exit_code = 125;
        } else {
            let oe = split_output_records(raw_output[..], out_buf, err_buf);
            if oe.len != 0 {
                err_buf.append(str("knix: ", oe, "\n")[..]);
                exit_code = 125;
            } else {
                exit_code = reply[1] as i32;
            }
        }
        knix_worker_proto::encode_response(exit_code, out_buf[..], err_buf[..], resp);
        if !win_pipe_write_all(stdout_h, resp[..]) { break; }
    }
    return 0;
}

fn main() {
    var app = kcli::AppSpec { .. };
    kcli::app_init(app, "knix", "", "Zero-HV Linux ELF execution runtime (Windows)");
    let f_worker = kcli::app_add_flag(app, kcli::FlagSpec { command: 0, name: "admission-worker", kind: kcli::KIND_SWITCH, summary: "Internal admission worker mode", .. });
    let f_worker_loop = kcli::app_add_flag(app, kcli::FlagSpec { command: 0, name: "admission-worker-loop", kind: kcli::KIND_SWITCH, summary: "Internal persistent admission worker mode", .. });

    let c_doc = kcli::ensure_command_path(app, "doctor", "Emit runtime diagnostics JSON");
    let f_doc_json = kcli::app_add_flag(app, kcli::FlagSpec { command: c_doc, name: "json", kind: kcli::KIND_SWITCH, required: true, summary: "Emit JSON output", .. });

    let c_ver = kcli::ensure_command_path(app, "version", "Emit runtime version JSON");
    let f_ver_json = kcli::app_add_flag(app, kcli::FlagSpec { command: c_ver, name: "json", kind: kcli::KIND_SWITCH, required: true, summary: "Emit JSON output", .. });

    let c_insp = kcli::ensure_command_path(app, "inspect", "Inspect an ELF image");
    app.commands[c_insp].min_args = 1;
    app.commands[c_insp].max_args = 1;
    let f_insp_json = kcli::app_add_flag(app, kcli::FlagSpec { command: c_insp, name: "json", kind: kcli::KIND_SWITCH, summary: "Emit JSON output", .. });

    let c_admit = kcli::ensure_command_path(app, "admit", "Admit a static x86-64 ELF image");
    app.commands[c_admit].min_args = 1;
    app.commands[c_admit].max_args = 1;

    let c_wkr = kcli::ensure_command_path(app, "worker", "Persistent warm AppContainer broker worker");

    let c_run = kcli::ensure_command_path(app, "run", "Run a Linux ELF binary in Windows user-mode sandbox");
    app.commands[c_run].min_args = 1;
    app.commands[c_run].max_args = -1;
    let f_ro       = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "ro", kind: kcli::KIND_TEXT, arity: 2, repeatable: true, summary: "Read-only file grant", .. });
    let f_ro_dir   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "ro-dir", kind: kcli::KIND_TEXT, arity: 2, repeatable: true, summary: "Read-only directory mount", .. });
    let f_rw_dir   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "rw-dir", kind: kcli::KIND_TEXT, arity: 2, repeatable: true, conflicts_with: "rw|rw-exclusive", summary: "Read-write directory mount", .. });
    let f_rw       = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "rw", kind: kcli::KIND_TEXT, conflicts_with: "rw-exclusive|rw-dir", summary: "Workspace directory", .. });
    let f_rw_excl  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "rw-exclusive", kind: kcli::KIND_TEXT, conflicts_with: "rw|rw-dir", summary: "Exclusive workspace directory", .. });
    let f_cwd      = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "cwd", kind: kcli::KIND_TEXT, summary: "Initial guest working directory", .. });
    let f_env      = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "env", kind: kcli::KIND_TEXT, repeatable: true, summary: "Guest environment KEY=VAL", .. });
    let f_tty      = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "tty", kind: kcli::KIND_SWITCH, conflicts_with: "stdin", summary: "Attach live TTY", .. });
    let f_stdin    = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "stdin", kind: kcli::KIND_TEXT, conflicts_with: "tty", summary: "Host file for guest stdin", .. });
    let f_deadline = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "sched-deadline", kind: kcli::KIND_SWITCH, repeatable: true, summary: "Grant SCHED_DEADLINE", .. });
    let f_nice     = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "rlimit-nice", kind: kcli::KIND_TEXT, repeatable: true, summary: "RLIMIT_NICE grant", .. });
    let f_rtprio   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "rlimit-rtprio", kind: kcli::KIND_TEXT, repeatable: true, summary: "RLIMIT_RTPRIO grant", .. });
    let f_mem      = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "mem-limit", kind: kcli::KIND_TEXT, repeatable: true, summary: "Memory limit in MB", .. });
    let f_fds      = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "max-fds", kind: kcli::KIND_TEXT, repeatable: true, summary: "Maximum file descriptors", .. });
    let f_procs    = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "max-procs", kind: kcli::KIND_TEXT, repeatable: true, summary: "Maximum guest processes", .. });
    let f_timeout  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "timeout", kind: kcli::KIND_TEXT, repeatable: true, conflicts_with: "no-timeout", summary: "Timeout in milliseconds", .. });
    let f_no_tmo   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "no-timeout", kind: kcli::KIND_SWITCH, conflicts_with: "timeout", summary: "Disable wall-clock timeout for supervised sessions", .. });
    let f_outlim   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "output-limit", kind: kcli::KIND_TEXT, repeatable: true, summary: "Output limit in MB", .. });
    let f_uid      = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "uid", kind: kcli::KIND_TEXT, repeatable: true, summary: "Guest UID", .. });
    let f_gid      = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "gid", kind: kcli::KIND_TEXT, repeatable: true, summary: "Guest GID", .. });
    let f_net      = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "net", kind: kcli::KIND_TEXT, repeatable: true, summary: "Network mode", .. });
    let f_blk_priv = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "block-private", kind: kcli::KIND_SWITCH, repeatable: true, summary: "Block private CIDR ranges", .. });
    let f_allow    = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "egress-allow-domains", kind: kcli::KIND_TEXT, repeatable: true, summary: "Allowed egress domains CSV", .. });
    let f_deny     = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "egress-deny-domains", kind: kcli::KIND_TEXT, repeatable: true, summary: "Denied egress domains CSV", .. });
    let f_ssh      = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "ssh-agent", kind: kcli::KIND_TEXT, implicit_value: "auto", repeatable: true, summary: "SSH agent endpoint", .. });

    let argv = args();
    var ctx = kcli::Context { .. };
    kcli::ctx_init_stdio(ctx);
    let empty_cfg: kcli::ConfigEntry[0] = [];
    var inv = kcli::Invocation { .. };
    var ok = kcli::parse_argv(app, argv[1..], inv);
    if ok && inv.action == kcli::ACTION_EXECUTE {
        ok = kcli::resolve_and_check(app, ctx, empty_cfg, inv);
    }
    if ok && inv.action == kcli::ACTION_HELP {
        write_stdout(USAGE);
        exit(0);
    }
    if !ok || inv.action != kcli::ACTION_EXECUTE {
        write_stderr(USAGE);
        exit(2);
    }
    if inv.command == 0 && kcli::resolved_active(inv, f_worker) {
        // Reply I/O and native guest teardown are complete before the disposable worker stops.
        let status = worker() as u32;
        knix_win::terminate_process(knix_win::current_process(), status);
        knix_win::exit_process(125);
        return;
    }
    if inv.command == 0 && kcli::resolved_active(inv, f_worker_loop) {
        let status = worker_loop() as u32;
        knix_win::terminate_process(knix_win::current_process(), status);
        knix_win::exit_process(125);
        return;
    }
    if inv.command == c_doc && kcli::resolved_active(inv, f_doc_json) {
        exit(knix_diagnostics::describe("doctor", "windows", 62));
    }
    if inv.command == c_ver && kcli::resolved_active(inv, f_ver_json) {
        exit(knix_diagnostics::describe("version", "windows", 62));
    }
    if inv.command == c_insp {
        exit(inspect_or_admit(kcli::positional_text(inv, 0), true, kcli::resolved_active(inv, f_insp_json)));
    }
    if inv.command == c_admit {
        exit(inspect_or_admit(kcli::positional_text(inv, 0), false));
    }
    if inv.command == c_wkr {
        exit(run_windows_worker());
    }
    if inv.command == c_run {
        if !inv.literal || inv.positionals.len == 0 || inv.positionals.len >= argv.len ||
           argv[argv.len - inv.positionals.len - 1] != "--" {
            write_stderr(USAGE);
            exit(2);
        }
        var inputs: u8[:][>..] = [];
        var ro_dirs: u8[:][>..] = [];
        var rw_dirs: u8[:][>..] = [];
        var env_vars: u8[:][>..] = [];
        let has_stdin = kcli::resolved_present(inv, f_stdin);
        let stdin_path = kcli::resolved_text(inv, f_stdin);
        let has_cwd = kcli::resolved_present(inv, f_cwd);
        let initial_cwd = kcli::resolved_text(inv, f_cwd);
        let live = kcli::resolved_active(inv, f_tty);
        let has_rw = kcli::resolved_present(inv, f_rw);
        let has_rw_excl = kcli::resolved_present(inv, f_rw_excl);
        let workspace = if has_rw { kcli::resolved_text(inv, f_rw) }
                        else { kcli::resolved_text(inv, f_rw_excl) };
        let exclusive_workspace = has_rw_excl;
        var identity = knix_policy::Identity {};
        var scheduling = knix_limit_calls::SchedulingGrant {};
        var net_cfg = knix_net_config::NetConfig {};
        scheduling.deadline = kcli::resolved_active(inv, f_deadline);
        scheduling.unbounded_timeout = kcli::resolved_active(inv, f_no_tmo);

        if (has_rw || has_rw_excl) && workspace.len == 0 { write_stderr(USAGE); exit(2); }
        if has_cwd && (initial_cwd.len == 0 || initial_cwd[0] != 47) { write_stderr(USAGE); exit(2); }
        if has_stdin && stdin_path.len == 0 { write_stderr(USAGE); exit(2); }

        for occ in inv.values {
            let val = inv.pool[occ.span.off..occ.span.off + occ.span.len];
            if occ.flag == f_ro { inputs.push(val); }
            else if occ.flag == f_ro_dir { ro_dirs.push(val); }
            else if occ.flag == f_rw_dir { rw_dirs.push(val); }
            else if occ.flag == f_env {
                if !knix_limit_calls::valid_env_entry(val) { write_stderr(USAGE); exit(2); }
                env_vars.push(val);
            } else if occ.flag == f_uid || occ.flag == f_gid {
                let value = knix_policy::parse_guest_id(val);
                if value == knix_workspace_transport::UNCHANGED_ID { write_stderr(USAGE); exit(2); }
                if occ.flag == f_uid { identity.uid = value; }
                else { identity.gid = value; }
            } else if occ.flag == f_nice || occ.flag == f_rtprio || occ.flag == f_mem ||
                      occ.flag == f_fds || occ.flag == f_procs || occ.flag == f_timeout || occ.flag == f_outlim {
                let opt = str("--", app.flags[occ.flag].name[..]);
                if !knix_limit_calls::grant_option(scheduling, opt[..], val) { write_stderr(USAGE); exit(2); }
            } else if occ.flag == f_net || occ.flag == f_allow || occ.flag == f_deny || occ.flag == f_ssh {
                let opt = str("--", app.flags[occ.flag].name[..]);
                let pair: const u8[:][2] = [opt[..], val];
                var pi: i64 = 0;
                if knix_net_config::parse_net_option(net_cfg, pair[..], pi, true) <= 0 { write_stderr(USAGE); exit(2); }
            } else if occ.flag == f_blk_priv {
                net_cfg.block_private = true;
            }
        }
        let guest_start = argv.len - inv.positionals.len;
        exit(run(argv[guest_start..], inputs[..], ro_dirs[..], rw_dirs[..], stdin_path, live, workspace, identity, scheduling,
                 env_vars[..], initial_cwd, exclusive_workspace, net_cfg));
    }
    write_stderr(USAGE);
    exit(2);
}
