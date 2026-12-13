import std;
import os;
import application.darwin_fs;
import application.darwin_run;
import application.diagnostics;
import application.identity_calls;
import application.inspect;
import application.resource_limit_calls;

namespace knix_darwin_cli;

let USAGE: const u8[:] = "Usage: knix inspect [--json] ELF\n       knix version --json\n       knix doctor --json\n       knix run [--stdin HOST_FILE] [--uid UID] [--gid GID] [--cwd GUEST_DIR] [--env KEY=VAL]... [--ro GUEST_PATH HOST_FILE]... [--ro-dir GUEST_DIR HOST_DIR]... [--rw HOST_DIRECTORY | --rw-exclusive HOST_DIRECTORY] [--rw-dir GUEST_DIR HOST_DIR]... [--net offline|loopback|online] [--block-private] [--egress-allow-domains CSV] [--egress-deny-domains CSV] [--ssh-agent[=ENDPOINT]] [--timeout MS] [--output-limit MB] [--mem-limit MB] [--max-fds N] [--max-procs N] -- ELF [ARG...]\n";

fn split_csv(csv: const u8[:], out: const u8[:][>..]&) {
    var start: i64 = 0;
    for i in 0..(csv.len + 1) {
        if i == csv.len || csv[i] == 44 {
            if i > start { out.push(csv[start..i]); }
            start = i + 1;
        }
    }
}

fn darwin_cli<Read>(read: Read) -> i64 {
    let argv = args();
    if argv.len == 2 && (argv[1] == "--help" || argv[1] == "-h") {
        write_stdout(USAGE);
        return 0;
    }
    if argv.len == 3 && argv[2] == "--json" && (argv[1] == "doctor" || argv[1] == "version") {
        return knix_diagnostics::describe(argv[1], "macos", 183);
    }
    if argv.len == 4 && argv[1] == "inspect" && argv[2] == "--json" {
        return knix_inspect::inspect_image(argv[3], read, true);
    }
    if argv.len == 3 && argv[1] == "inspect" {
        return knix_inspect::inspect_image(argv[2], read);
    }
    if argv.len >= 4 && argv[1] == "run" {
        var i: i64 = 2;
        var inputs: u8[:][>..] = [];
        var ro_dirs: u8[:][>..] = [];
        var rw_dirs: u8[:][>..] = [];
        var env_vars: u8[:][>..] = [];
        var rw_dir: const u8[:] = "";
        var exclusive = false;
        var stdin_file: const u8[:] = "";
        var initial_cwd: const u8[:] = "";
        var scheduling = knix_limit_calls::SchedulingGrant {};
        var identity = knix_identity_calls::IdentityGrant {};
        var net_cfg = knix_darwin_fs::NetConfig {};
        var ssh_spec: const u8[:] = "";
        var ssh_requested = false;

        while i < argv.len {
            if argv[i] == "--" { break; }
            if argv[i] == "--ro" && i + 2 < argv.len {
                inputs.push(argv[i + 1]);
                inputs.push(argv[i + 2]);
                i += 3;
            } else if argv[i] == "--ro-dir" && i + 2 < argv.len {
                ro_dirs.push(argv[i + 1]);
                ro_dirs.push(argv[i + 2]);
                i += 3;
            } else if argv[i] == "--rw-dir" && i + 2 < argv.len {
                rw_dirs.push(argv[i + 1]);
                rw_dirs.push(argv[i + 2]);
                i += 3;
            } else if (argv[i] == "--rw" || argv[i] == "--rw-exclusive") &&
                      rw_dir.len == 0 && i + 1 < argv.len && argv[i + 1].len != 0 {
                exclusive = argv[i] == "--rw-exclusive";
                rw_dir = argv[i + 1];
                i += 2;
            } else if argv[i] == "--cwd" && initial_cwd.len == 0 && i + 1 < argv.len && argv[i + 1].len != 0 && argv[i + 1][0] == 47 {
                initial_cwd = argv[i + 1];
                i += 2;
            } else if argv[i] == "--env" && i + 1 < argv.len && knix_limit_calls::valid_env_entry(argv[i + 1]) {
                env_vars.push(argv[i + 1]);
                i += 2;
            } else if argv[i] == "--stdin" && stdin_file.len == 0 && i + 1 < argv.len && argv[i + 1].len != 0 {
                stdin_file = argv[i + 1];
                i += 2;
            } else if argv[i] == "--net" && i + 1 < argv.len {
                if !knix_darwin_fs::parse_net_mode(argv[i + 1], net_cfg) { break; }
                i += 2;
            } else if argv[i] == "--block-private" {
                net_cfg.block_private = true;
                i += 1;
            } else if argv[i] == "--egress-allow-domains" && i + 1 < argv.len {
                var tmp_doms: const u8[:][>..] = [];
                split_csv(argv[i + 1], tmp_doms);
                net_cfg.allow_count += tmp_doms.len;
                i += 2;
            } else if argv[i] == "--egress-deny-domains" && i + 1 < argv.len {
                var tmp_doms: const u8[:][>..] = [];
                split_csv(argv[i + 1], tmp_doms);
                net_cfg.deny_count += tmp_doms.len;
                i += 2;
            } else if argv[i] == "--ssh-agent" {
                ssh_requested = true;
                ssh_spec = "auto";
                i += 1;
            } else if argv[i].len > 12 && argv[i][..12] == "--ssh-agent=" {
                ssh_requested = true;
                ssh_spec = argv[i][12..];
                i += 1;
            } else if argv[i] == "--sched-deadline" {
                scheduling.deadline = true;
                i += 1;
            } else if i + 1 < argv.len && knix_limit_calls::grant_option(scheduling, argv[i], argv[i + 1]) {
                i += 2;
            } else if i + 1 < argv.len && (argv[i] == "--uid" || argv[i] == "--gid") {
                if !knix_identity_calls::identity_grant(identity, argv[i], argv[i + 1]) { break; }
                i += 2;
            } else {
                break;
            }
        }
        if i + 1 < argv.len && argv[i] == "--" {
            if ssh_requested {
                if !knix_darwin_fs::resolve_ssh_agent_env(ssh_spec, net_cfg.ssh_agent_endpoint) {
                    write_stderr("knix: invalid or unavailable --ssh-agent endpoint\n");
                    return 126;
                }
                net_cfg.ssh_agent_enabled = true;
            }
            return knix_darwin_run::run_darwin(
                argv[(i + 1)..], inputs[..], ro_dirs[..], rw_dirs[..], rw_dir,
                stdin_file, scheduling, identity, read, env_vars[..],
                initial_cwd, exclusive, net_cfg,
            );
        }
    }
    write_stderr(USAGE);
    return 2;
}
