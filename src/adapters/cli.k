import std;
import os;
import application.inspect;
import application.diagnostics;
import application.identity_calls;
import application.net_config;
import application.resource_limit_calls;
import application.run;

namespace knix_cli;

let USAGE: const u8[:] = "Usage: knix inspect [--json] ELF\n       knix version --json\n       knix doctor --json\n       knix run [--tty | --stdin HOST_FILE] [--uid UID] [--gid GID] [--cwd GUEST_DIR] [--env KEY=VAL]... [--ro GUEST_PATH HOST_FILE]... [--ro-dir GUEST_DIR HOST_DIR]... [--rw-dir GUEST_DIR HOST_DIR]... [--rw HOST_DIRECTORY | --rw-exclusive HOST_DIRECTORY] [--net offline|loopback|online] [--block-private] [--egress-allow-domains CSV] [--egress-deny-domains CSV] [--ssh-agent [auto|PATH]] [--timeout MS] [--output-limit MB] [--mem-limit MB] [--max-fds N] [--max-procs N] [--rlimit-nice N] [--rlimit-rtprio N] [--sched-deadline] -- ELF [ARG...]\n";

fn dispatch<Read, Run>(read: Read, run: Run, machine: i32, host: const u8[:]) -> i64 {
    let argv = args();
    if argv.len == 2 && (argv[1] == "--help" || argv[1] == "-h") {
        write_stdout(USAGE);
        return 0;
    }
    if argv.len == 3 && argv[2] == "--json" && (argv[1] == "doctor" || argv[1] == "version") {
        return knix_diagnostics::describe(argv[1], host, machine);
    }
    if argv.len == 4 && argv[1] == "inspect" && argv[2] == "--json" {
        return knix_inspect::inspect_image(argv[3], read, true);
    }
    if argv.len == 3 && argv[1] == "inspect" { return knix_inspect::inspect_image(argv[2], read); }
    if argv.len >= 4 && argv[1] == "run" {
        var i = 2;
        var inputs: u8[:][>..] = [];
        var ro_dirs: u8[:][>..] = [];
        var rw_dirs: u8[:][>..] = [];
        var env_vars: u8[:][>..] = [];
        var rw_dir: const u8[:] = "";
        var exclusive = false;
        var stdin_file: const u8[:] = "";
        var initial_cwd: const u8[:] = "";
        var use_tty = false;
        var scheduling = knix_limit_calls::SchedulingGrant {};
        var identity = knix_identity_calls::IdentityGrant {};
        var net_cfg = knix_net_config::NetConfig {};
        while i + 1 < argv.len {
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
                      rw_dir.len == 0 && argv[i + 1].len != 0 {
                exclusive = argv[i] == "--rw-exclusive";
                rw_dir = argv[i + 1];
                i += 2;
            } else if argv[i] == "--cwd" && initial_cwd.len == 0 && argv[i + 1].len != 0 && argv[i + 1][0] == 47 {
                initial_cwd = argv[i + 1];
                i += 2;
            } else if argv[i] == "--env" && knix_limit_calls::valid_env_entry(argv[i + 1]) {
                env_vars.push(argv[i + 1]);
                i += 2;
            } else if argv[i] == "--tty" && !use_tty && stdin_file.len == 0 {
                use_tty = true;
                i += 1;
            } else if argv[i] == "--stdin" && !use_tty && stdin_file.len == 0 && argv[i + 1].len != 0 {
                stdin_file = argv[i + 1];
                i += 2;
            } else if argv[i] == "--sched-deadline" {
                scheduling.deadline = true;
                i += 1;
            } else if knix_limit_calls::grant_option(scheduling, argv[i], argv[i + 1]) { i += 2; }
            else if argv[i] == "--uid" || argv[i] == "--gid" {
                if !knix_identity_calls::identity_grant(identity, argv[i], argv[i + 1]) { break; }
                i += 2;
            } else {
                let net_rc = knix_net_config::parse_net_option(net_cfg, argv, i, false);
                if net_rc <= 0 { break; }
            }
        }
        if i + 1 < argv.len && argv[i] == "--" {
            return run(argv[i + 1..], inputs[..], ro_dirs[..], rw_dirs[..], rw_dir, stdin_file, use_tty, scheduling, identity, env_vars[..], initial_cwd, exclusive, net_cfg);
        }
    }
    write_stderr(USAGE);
    return 2;
}

fn main_cli<Read, Fork>(machine: i32, read: Read, fork: Fork) -> i64 {
    let run = fn[machine: i32, read: Read, fork: Fork](argv: u8[:][:], inputs: u8[:][:], ro_dirs: u8[:][:], rw_dirs: u8[:][:],
                                                       rw_dir: const u8[:], stdin_file: const u8[:], use_tty: bool,
                                                       scheduling: knix_limit_calls::SchedulingGrant,
                                                       identity: knix_identity_calls::IdentityGrant,
                                                       env_vars: u8[:][:], initial_cwd: const u8[:], exclusive: bool,
                                                       net_cfg: knix_net_config::NetConfig) -> i64 {
        return knix_run::run_with_standard_streams(argv, inputs, ro_dirs, rw_dir, stdin_file, machine, scheduling, identity,
                                                   read, fork, use_tty, env_vars, initial_cwd, exclusive, rw_dirs, net_cfg);
    };
    return dispatch(read, run, machine, "linux");
}

fn inspect_cli<Read>(read: Read) -> i64 {
    let run = fn(_argv: u8[:][:], _inputs: u8[:][:], _ro_dirs: u8[:][:], _rw_dirs: u8[:][:], _rw_dir: const u8[:], _stdin_file: const u8[:], _use_tty: bool,
                 _scheduling: knix_limit_calls::SchedulingGrant,
                 _identity: knix_identity_calls::IdentityGrant,
                 _env_vars: u8[:][:], _initial_cwd: const u8[:], _exclusive: bool,
                 _net_cfg: knix_net_config::NetConfig) -> i64 {
        return knix_run::unavailable();
    };
    return dispatch(read, run, 0, "macos");
}
