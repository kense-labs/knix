import knix_core from "./src";
import knix_core.application.file_snapshots;
import knix_core.application.inspect;
import knix_core.application.diagnostics;
import knix_core.application.net_config;
import knix_core.application.program_image;
import knix_core.application.resource_limit_calls;
import knix_core.application.windows_admission;
import knix_core.application.windows_exec;
import knix_core.application.windows_net;
import knix_core.application.windows_run;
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

let REPLY_WORDS: i64 = knix_windows_admission::REPLY_WORDS;
let ADMISSION_TIMEOUT_MS: u32 = 5000;
let USAGE: const u8[:] = "Usage: knix inspect [--json] ELF\n       knix version --json\n       knix doctor --json\n       knix admit ELF\n       knix run [--tty | --stdin HOST_FILE] [--uid UID] [--gid GID] [--cwd GUEST_DIR] [--env KEY=VAL]... [--ro GUEST_PATH HOST_FILE]... [--ro-dir GUEST_DIR HOST_DIR]... [--rw-dir GUEST_DIR HOST_DIR]... [--rw HOST_DIRECTORY | --rw-exclusive HOST_DIRECTORY] [--net offline|loopback|online] [--block-private] [--egress-allow-domains CSV] [--egress-deny-domains CSV] [--ssh-agent [auto|PIPE]] [--timeout MS] [--output-limit MB] [--mem-limit MB] [--max-fds N] [--max-procs N] [--rlimit-nice N] [--rlimit-rtprio N] [--sched-deadline] -- ELF [ARG ...]\n";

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
    if !knix_windows_admission::worker_read_input(knix_execution::MAX_IMAGE_BYTES, knix_stack::MAX_ARG_BYTES,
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
    var image: u8[>..] = [];
    if !knix_windows_admission::read_image(path, knix_execution::MAX_IMAGE_BYTES, image) {
        if structured {
            write_stdout("{\"schema\":1,\"error\":\"read_failed\"}\n");
            return 2;
        }
        write_stderr("knix: cannot read ELF image\n");
        return if inspecting { 2 } else { 126 };
    }
    if inspecting { return knix_inspect::inspect_bytes(image[..], structured); }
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

fn run(argv: u8[:][:], inputs: u8[:][:], ro_dirs: u8[:][:], stdin_path: const u8[:], live: bool,
       workspace: const u8[:], identity: knix_policy::Identity, scheduling: knix_limit_calls::SchedulingGrant,
       env_vars: u8[:][:] = [], initial_cwd: const u8[:] = "", exclusive_workspace: bool = false,
       net_cfg: knix_net_config::NetConfig = knix_net_config::NetConfig {}) -> i64 {
    var image: u8[>..] = [];
    if !knix_windows_admission::read_image(argv[0], knix_execution::MAX_IMAGE_BYTES, image) {
        write_stderr("knix: cannot read ELF image\n");
        return 126;
    }
    var packed: u8[>..] = [];
    for arg in argv {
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
    var ro_mounts = knix_ro_mounts::RoMounts {};
    var normalized_ro: u8[:][>..] = [];
    var ro_path_buf: u8[>..] = [];
    var ro_starts: i64[>..] = [];
    var ro_limits: i64[>..] = [];
    for i in ro_dirs.len / 2 {
        let guest_dir = ro_dirs[i * 2];
        let host_dir = ro_dirs[i * 2 + 1];
        if host_dir.len == 0 || knix_ro_mounts::add_mount(ro_mounts, guest_dir, true) < 0 {
            write_stderr("knix: invalid read-only directory mount\n");
            return 126;
        }
        let norm = knix_ro_mounts::mount_path(ro_mounts, i);
        if norm == "/dev" || knix_resources::descendant(norm, "/dev") ||
           norm == "/proc" || knix_resources::descendant(norm, "/proc") ||
           (workspace.len != 0 && knix_workspace::mount_member(norm) >= 0) {
            write_stderr("knix: invalid read-only directory mount\n");
            return 126;
        }
        ro_starts.push(ro_path_buf.len);
        ro_path_buf.append(norm);
        ro_limits.push(ro_path_buf.len);
    }
    for i in ro_dirs.len / 2 {
        normalized_ro.push(ro_path_buf[ro_starts[i]..ro_limits[i]]);
        normalized_ro.push(ro_dirs[i * 2 + 1]);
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
    let worker_timeout_ms = knix_limit_calls::timeout_ms(scheduling, 4000) as u64;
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
                                                            net_active, serve_net, normalized_ro[..],
                                                            packed_env[..], initial_cwd, worker_timeout_ms, output_limit, exclusive_workspace);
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

fn main() {
    let argv = args();
    if argv.len == 2 && argv[1] == "--admission-worker" {
        // Reply I/O and native guest teardown are complete before the disposable worker stops.
        let status = worker() as u32;
        knix_win::terminate_process(knix_win::current_process(), status);
        knix_win::exit_process(125);
        return;
    }
    if argv.len == 3 && argv[2] == "--json" && (argv[1] == "doctor" || argv[1] == "version") {
        exit(knix_diagnostics::describe(argv[1], "windows", 62));
    }
    if argv.len == 4 && argv[1] == "inspect" && argv[2] == "--json" {
        exit(inspect_or_admit(argv[3], true, true));
    }
    if argv.len >= 4 && argv[1] == "run" {
        var offset: i64 = 2;
        var inputs: u8[:][>..] = [];
        var ro_dirs: u8[:][>..] = [];
        var env_vars: u8[:][>..] = [];
        var stdin_path: const u8[:] = "";
        var initial_cwd: const u8[:] = "";
        var live = false;
        var workspace: const u8[:] = "";
        var identity = knix_policy::Identity {};
        var scheduling = knix_limit_calls::SchedulingGrant {};
        var exclusive_workspace = false;
        var net_cfg = knix_net_config::NetConfig {};
        while offset + 1 < argv.len {
            if argv[offset] == "--ro" && offset + 2 < argv.len {
                inputs.push(argv[offset + 1]);
                inputs.push(argv[offset + 2]);
                offset += 3;
            } else if argv[offset] == "--ro-dir" && offset + 2 < argv.len {
                ro_dirs.push(argv[offset + 1]);
                ro_dirs.push(argv[offset + 2]);
                offset += 3;
            } else if argv[offset] == "--rw-dir" && offset + 2 < argv.len && workspace.len == 0 && argv[offset + 2].len != 0 {
                workspace = argv[offset + 2];
                offset += 3;
            } else if argv[offset] == "--rw" && workspace.len == 0 && argv[offset + 1].len != 0 {
                workspace = argv[offset + 1];
                offset += 2;
            } else if argv[offset] == "--cwd" && initial_cwd.len == 0 && argv[offset + 1].len != 0 && argv[offset + 1][0] == 47 {
                initial_cwd = argv[offset + 1];
                offset += 2;
            } else if argv[offset] == "--env" && knix_limit_calls::valid_env_entry(argv[offset + 1]) {
                env_vars.push(argv[offset + 1]);
                offset += 2;
            } else if argv[offset] == "--uid" || argv[offset] == "--gid" {
                let value = knix_policy::parse_guest_id(argv[offset + 1]);
                if value == knix_workspace_transport::UNCHANGED_ID { break; }
                if argv[offset] == "--uid" { identity.uid = value; }
                else { identity.gid = value; }
                offset += 2;
            } else if argv[offset] == "--tty" && !live && stdin_path.len == 0 {
                live = true;
                offset += 1;
            } else if argv[offset] == "--stdin" && !live && stdin_path.len == 0 && argv[offset + 1].len != 0 {
                stdin_path = argv[offset + 1];
                offset += 2;
            } else if argv[offset] == "--sched-deadline" {
                scheduling.deadline = true;
                offset += 1;
            } else if knix_limit_calls::grant_option(scheduling, argv[offset], argv[offset + 1]) {
                offset += 2;
            } else if argv[offset] == "--rw-exclusive" && workspace.len == 0 && argv[offset + 1].len != 0 {
                workspace = argv[offset + 1];
                exclusive_workspace = true;
                offset += 2;
            } else {
                let net_rc = knix_net_config::parse_net_option(net_cfg, argv, offset, true);
                if net_rc <= 0 { break; }
            }
        }
        if offset + 1 < argv.len && argv[offset] == "--" {
            exit(run(argv[offset + 1..], inputs[..], ro_dirs[..], stdin_path, live, workspace, identity, scheduling,
                     env_vars[..], initial_cwd, exclusive_workspace, net_cfg));
        }
    }
    if argv.len == 3 && (argv[1] == "admit" || argv[1] == "inspect") { exit(inspect_or_admit(argv[2], argv[1] == "inspect")); }
    if argv.len == 2 && (argv[1] == "--help" || argv[1] == "-h") {
        write_stdout(USAGE);
        exit(0);
    }
    write_stderr(USAGE);
    exit(2);
}
