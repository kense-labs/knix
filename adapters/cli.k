import std;
import os;
import application.inspect;
import application.diagnostics;
import application.identity_calls;
import application.net_config;
import application.resource_limit_calls;
import application.run;
import kcli;

namespace knix_cli;

let USAGE: const u8[:] = "Usage: knix inspect [--json] ELF\n       knix version --json\n       knix doctor --json\n       knix run [--tty | --stdin HOST_FILE] [--uid UID] [--gid GID] [--cwd GUEST_DIR] [--env KEY=VAL]... [--ro GUEST_PATH HOST_FILE]... [--ro-dir GUEST_DIR HOST_DIR]... [--rw-dir GUEST_DIR HOST_DIR]... [--rw HOST_DIRECTORY | --rw-exclusive HOST_DIRECTORY] [--net offline|loopback|online] [--block-private] [--egress-allow-domains CSV] [--egress-deny-domains CSV] [--ssh-agent [auto|PATH]] [--timeout MS] [--output-limit MB] [--mem-limit MB] [--max-fds N] [--max-procs N] [--rlimit-nice N] [--rlimit-rtprio N] [--sched-deadline] -- ELF [ARG...]\n";

fn dispatch<Read, Run, Worker, Restore>(read: Read, run: Run, worker: Worker, restore: Restore, machine: i32, host: const u8[:]) -> i64 {
    var app = kcli::AppSpec { .. };
    kcli::app_init(app, "knix", "", "Zero-HV Linux ELF execution runtime");
    app.commands[0].require_subcommand = true;

    let c_doc = kcli::ensure_command_path(app, "doctor", "Emit runtime diagnostics JSON");
    let f_doc_json = kcli::app_add_flag(app, kcli::FlagSpec { command: c_doc, name: "json", kind: kcli::KIND_SWITCH, required: true, summary: "Emit JSON output", .. });

    let c_ver = kcli::ensure_command_path(app, "version", "Emit runtime version JSON");
    let f_ver_json = kcli::app_add_flag(app, kcli::FlagSpec { command: c_ver, name: "json", kind: kcli::KIND_SWITCH, required: true, summary: "Emit JSON output", .. });

    let c_insp = kcli::ensure_command_path(app, "inspect", "Inspect a static/dynamic ELF image");
    app.commands[c_insp].min_args = 1;
    app.commands[c_insp].max_args = 1;
    let f_insp_json = kcli::app_add_flag(app, kcli::FlagSpec { command: c_insp, name: "json", kind: kcli::KIND_SWITCH, summary: "Emit JSON output", .. });

    let c_worker = kcli::ensure_command_path(app, "worker", "Run persistent warm worker over stdio");

    let c_run = kcli::ensure_command_path(app, "run", "Run a Linux ELF binary in zero-HV sandbox");
    app.commands[c_run].min_args = 1;
    app.commands[c_run].max_args = -1;
    let f_ro       = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "ro", kind: kcli::KIND_TEXT, arity: 2, repeatable: true, summary: "Read-only file grant", .. });
    let f_ro_dir   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "ro-dir", kind: kcli::KIND_TEXT, arity: 2, repeatable: true, summary: "Read-only directory mount", .. });
    let f_rw_dir   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "rw-dir", kind: kcli::KIND_TEXT, arity: 2, repeatable: true, summary: "Read-write directory mount", .. });
    let f_rw       = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "rw", kind: kcli::KIND_TEXT, conflicts_with: "rw-exclusive", summary: "Workspace directory", .. });
    let f_rw_excl  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "rw-exclusive", kind: kcli::KIND_TEXT, conflicts_with: "rw", summary: "Exclusive workspace directory", .. });
    let f_hostname = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "hostname", kind: kcli::KIND_TEXT, summary: "Guest UTS hostname", .. });
    let f_elf = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "elf", kind: kcli::KIND_TEXT, summary: "ELF file to load separately from guest argv[0]", .. });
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
    let f_ckpt     = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "checkpoint-out", kind: kcli::KIND_TEXT, summary: "Checkpoint snapshot output path", .. });

    let c_restore = kcli::ensure_command_path(app, "restore", "Restore a guest from a verified KNIXSNAP v1 snapshot");
    let f_rs_snap  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "snapshot", kind: kcli::KIND_TEXT, required: true, summary: "Snapshot file path", .. });
    let f_rs_ro    = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "ro", kind: kcli::KIND_TEXT, arity: 2, repeatable: true, summary: "Read-only file grant", .. });
    let f_rs_rodir = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "ro-dir", kind: kcli::KIND_TEXT, arity: 2, repeatable: true, summary: "Read-only directory mount", .. });
    let f_rs_rwdir = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "rw-dir", kind: kcli::KIND_TEXT, arity: 2, repeatable: true, summary: "Read-write directory mount", .. });
    let f_rs_rw    = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "rw", kind: kcli::KIND_TEXT, summary: "Workspace directory", .. });
    let f_rs_net   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "net", kind: kcli::KIND_TEXT, repeatable: true, summary: "Network mode", .. });
    let f_rs_blkp  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "block-private", kind: kcli::KIND_SWITCH, repeatable: true, summary: "Block private CIDR ranges", .. });
    let f_rs_allow = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "egress-allow-domains", kind: kcli::KIND_TEXT, repeatable: true, summary: "Allowed egress domains CSV", .. });
    let f_rs_deny  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "egress-deny-domains", kind: kcli::KIND_TEXT, repeatable: true, summary: "Denied egress domains CSV", .. });
    let f_rs_mem   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "mem-limit", kind: kcli::KIND_TEXT, repeatable: true, summary: "Memory limit in MB", .. });
    let f_rs_procs = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "max-procs", kind: kcli::KIND_TEXT, repeatable: true, summary: "Maximum guest processes", .. });
    let f_rs_tmo   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "timeout", kind: kcli::KIND_TEXT, repeatable: true, summary: "Timeout in milliseconds", .. });
    let f_rs_notmo = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "no-timeout", kind: kcli::KIND_SWITCH, summary: "Disable wall-clock timeout", .. });
    let f_rs_ckpt  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "checkpoint-out", kind: kcli::KIND_TEXT, summary: "Next checkpoint output path", .. });
    let f_rs_uid   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "uid", kind: kcli::KIND_TEXT, repeatable: true, summary: "Guest UID", .. });
    let f_rs_gid   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "gid", kind: kcli::KIND_TEXT, repeatable: true, summary: "Guest GID", .. });
    let f_rs_host  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "hostname", kind: kcli::KIND_TEXT, repeatable: true, summary: "Guest hostname", .. });
    let f_rs_cwd   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "cwd", kind: kcli::KIND_TEXT, summary: "Guest working directory", .. });
    let f_rs_ssh   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_restore, name: "ssh-agent", kind: kcli::KIND_TEXT, implicit_value: "auto", repeatable: true, summary: "SSH agent endpoint", .. });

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
        return 0;
    }
    if !ok || inv.action != kcli::ACTION_EXECUTE {
        write_stderr(USAGE);
        return 2;
    }
    if inv.command == c_doc && kcli::resolved_active(inv, f_doc_json) {
        return knix_diagnostics::describe("doctor", host, machine);
    }
    if inv.command == c_ver && kcli::resolved_active(inv, f_ver_json) {
        return knix_diagnostics::describe("version", host, machine);
    }
    if inv.command == c_insp {
        return knix_inspect::inspect_image(kcli::positional_text(inv, 0), read, kcli::resolved_active(inv, f_insp_json));
    }
    if inv.command == c_worker {
        return worker();
    }
    if inv.command == c_run {
        if !inv.literal || inv.positionals.len == 0 || inv.positionals.len >= argv.len ||
           argv[argv.len - inv.positionals.len - 1] != "--" {
            write_stderr(USAGE);
            return 2;
        }
        var inputs: u8[:][>..] = [];
        var ro_dirs: u8[:][>..] = [];
        var rw_dirs: u8[:][>..] = [];
        var env_vars: u8[:][>..] = [];
        let has_rw = kcli::resolved_present(inv, f_rw);
        let has_rw_excl = kcli::resolved_present(inv, f_rw_excl);
        let rw_dir = if has_rw { kcli::resolved_text(inv, f_rw) } else { kcli::resolved_text(inv, f_rw_excl) };
        let exclusive = has_rw_excl;
        let has_stdin = kcli::resolved_present(inv, f_stdin);
        let stdin_file = kcli::resolved_text(inv, f_stdin);
        let has_cwd = kcli::resolved_present(inv, f_cwd);
        let initial_cwd = kcli::resolved_text(inv, f_cwd);
        let use_tty = kcli::resolved_active(inv, f_tty);
        var scheduling = knix_limit_calls::SchedulingGrant {};
        var identity = knix_identity_calls::IdentityGrant {};
        var net_cfg = knix_net_config::NetConfig {};
        scheduling.deadline = kcli::resolved_active(inv, f_deadline);
        scheduling.unbounded_timeout = kcli::resolved_active(inv, f_no_tmo);

        if (has_rw || has_rw_excl) && rw_dir.len == 0 { write_stderr(USAGE); return 2; }
        if has_cwd && (initial_cwd.len == 0 || initial_cwd[0] != 47) { write_stderr(USAGE); return 2; }
        if has_stdin && stdin_file.len == 0 { write_stderr(USAGE); return 2; }

        for occ in inv.values {
            let val = inv.pool[occ.span.off..occ.span.off + occ.span.len];
            if occ.flag == f_ro { inputs.push(val); }
            else if occ.flag == f_ro_dir { ro_dirs.push(val); }
            else if occ.flag == f_rw_dir { rw_dirs.push(val); }
            else if occ.flag == f_env {
                if !knix_limit_calls::valid_env_entry(val) { write_stderr(USAGE); return 2; }
                env_vars.push(val);
            } else if occ.flag == f_nice || occ.flag == f_rtprio || occ.flag == f_mem ||
                      occ.flag == f_fds || occ.flag == f_procs || occ.flag == f_timeout || occ.flag == f_outlim {
                let opt = str("--", app.flags[occ.flag].name[..]);
                if !knix_limit_calls::grant_option(scheduling, opt[..], val) { write_stderr(USAGE); return 2; }
            } else if occ.flag == f_uid || occ.flag == f_gid {
                let opt = str("--", app.flags[occ.flag].name[..]);
                if !knix_identity_calls::identity_grant(identity, opt[..], val) { write_stderr(USAGE); return 2; }
            } else if occ.flag == f_net || occ.flag == f_allow || occ.flag == f_deny || occ.flag == f_ssh {
                let opt = str("--", app.flags[occ.flag].name[..]);
                let pair: const u8[:][2] = [opt[..], val];
                var pi: i64 = 0;
                if knix_net_config::parse_net_option(net_cfg, pair[..], pi, false) <= 0 { write_stderr(USAGE); return 2; }
            } else if occ.flag == f_blk_priv {
                net_cfg.block_private = true;
            }
        }
        if kcli::resolved_present(inv, f_hostname) {
            let hostname = kcli::resolved_text(inv, f_hostname);
            if hostname.len == 0 || hostname.len > 64 { write_stderr("knix: invalid hostname length\n"); return 2; }
            net_cfg.pod.hostname = hostname;
        }
        let elf_path = kcli::resolved_text(inv,f_elf);
        let ckpt_out = kcli::resolved_text(inv, f_ckpt);
        let guest_start = argv.len - inv.positionals.len;
        return run(argv[guest_start..], inputs[..], ro_dirs[..], rw_dirs[..], rw_dir, stdin_file, use_tty, scheduling, identity, env_vars[..], initial_cwd, exclusive, net_cfg, elf_path, ckpt_out);
    }
    if inv.command == c_restore {
        var inputs: u8[:][>..] = [];
        var ro_dirs: u8[:][>..] = [];
        var rw_dirs: u8[:][>..] = [];
        let rw_dir = kcli::resolved_text(inv, f_rs_rw);
        let snap_path = kcli::resolved_text(inv, f_rs_snap);
        let ckpt_out = kcli::resolved_text(inv, f_rs_ckpt);
        var scheduling = knix_limit_calls::SchedulingGrant {};
        var identity = knix_identity_calls::IdentityGrant {};
        var net_cfg = knix_net_config::NetConfig {};
        scheduling.unbounded_timeout = kcli::resolved_active(inv, f_rs_notmo);
        for occ in inv.values {
            let val = inv.pool[occ.span.off..occ.span.off + occ.span.len];
            if occ.flag == f_rs_ro { inputs.push(val); }
            else if occ.flag == f_rs_rodir { ro_dirs.push(val); }
            else if occ.flag == f_rs_rwdir { rw_dirs.push(val); }
            else if occ.flag == f_rs_mem || occ.flag == f_rs_procs || occ.flag == f_rs_tmo {
                let opt = str("--", app.flags[occ.flag].name[..]);
                if !knix_limit_calls::grant_option(scheduling, opt[..], val) { write_stderr(USAGE); return 2; }
            } else if occ.flag == f_rs_net || occ.flag == f_rs_allow || occ.flag == f_rs_deny {
                let opt = str("--", app.flags[occ.flag].name[..]);
                let pair: const u8[:][2] = [opt[..], val];
                var pi: i64 = 0;
                if knix_net_config::parse_net_option(net_cfg, pair[..], pi, false) <= 0 { write_stderr(USAGE); return 2; }
            } else if occ.flag == f_rs_blkp {
                net_cfg.block_private = true;
            } else if occ.flag == f_rs_host {
                if val.len == 0 || val.len > 64 { write_stderr("knix: invalid hostname length\n"); return 2; }
                net_cfg.pod.hostname = val;
            } else if occ.flag == f_rs_ssh {
                let pair: const u8[:][2] = ["--ssh-agent", val];
                var pi: i64 = 0;
                if knix_net_config::parse_net_option(net_cfg, pair[..], pi, false) <= 0 { write_stderr(USAGE); return 2; }
            } else if occ.flag == f_rs_uid || occ.flag == f_rs_gid {
                let opt = if occ.flag == f_rs_uid { "--uid" } else { "--gid" };
                if !knix_identity_calls::identity_grant(identity, opt, val) { write_stderr(USAGE); return 2; }
            }
        }
        return restore(snap_path, inputs[..], ro_dirs[..], rw_dirs[..], rw_dir, scheduling, identity, net_cfg, ckpt_out);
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
                                                       net_cfg: knix_net_config::NetConfig, elf_path: const u8[:],
                                                       ckpt_out: const u8[:]) -> i64 {
        return knix_run::run_with_standard_streams(argv, inputs, ro_dirs, rw_dir, stdin_file, machine, scheduling, identity,
                                                   read, fork, use_tty, env_vars, initial_cwd, exclusive, rw_dirs, net_cfg, elf_path, false, "", "", ckpt_out);
    };
    let worker = fn[machine: i32, read: Read, fork: Fork]() -> i64 {
        return knix_run::run_linux_worker(machine, read, fork);
    };
    let restore = fn[machine: i32, read: Read, fork: Fork](snap: const u8[:], inputs: u8[:][:], ro_dirs: u8[:][:], rw_dirs: u8[:][:],
                                                           rw_dir: const u8[:], scheduling: knix_limit_calls::SchedulingGrant,
                                                           identity: knix_identity_calls::IdentityGrant,
                                                           net_cfg: knix_net_config::NetConfig, ckpt_out: const u8[:]) -> i64 {
        return knix_run::restore_with_standard_streams(snap, inputs, ro_dirs, rw_dir, machine, scheduling, identity,
                                                       read, fork, false, false, rw_dirs, net_cfg, ckpt_out);
    };
    return dispatch(read, run, worker, restore, machine, "linux");
}

fn inspect_cli<Read>(read: Read) -> i64 {
    let run = fn(_argv: u8[:][:], _inputs: u8[:][:], _ro_dirs: u8[:][:], _rw_dirs: u8[:][:], _rw_dir: const u8[:], _stdin_file: const u8[:], _use_tty: bool,
                 _scheduling: knix_limit_calls::SchedulingGrant,
                 _identity: knix_identity_calls::IdentityGrant,
                 _env_vars: u8[:][:], _initial_cwd: const u8[:], _exclusive: bool,
                 _net_cfg: knix_net_config::NetConfig, _elf_path: const u8[:], _ckpt_out: const u8[:]) -> i64 {
        return knix_run::unavailable();
    };
    let worker = fn() -> i64 { return knix_run::unavailable(); };
    let restore = fn(_snap: const u8[:], _inputs: u8[:][:], _ro_dirs: u8[:][:], _rw_dirs: u8[:][:], _rw_dir: const u8[:],
                     _scheduling: knix_limit_calls::SchedulingGrant, _identity: knix_identity_calls::IdentityGrant,
                     _net_cfg: knix_net_config::NetConfig, _ckpt_out: const u8[:]) -> i64 {
        return knix_run::unavailable();
    };
    return dispatch(read, run, worker, restore, 0, "macos");
}
