import std;
import os;
import knix_core.platform.darwin_file;
import knix_core.application.darwin_x64_run;
import knix_core.application.diagnostics;
import knix_core.application.inspect;
import knix_core.application.identity_calls;
import knix_core.application.resource_limit_calls;

fn main() {
    let argv = args();
    if argv.len == 3 && argv[2] == "--json" && (argv[1] == "version" || argv[1] == "doctor") {
        exit(knix_diagnostics::describe(argv[1], "macos", 62));
    }
    if (argv.len == 3 || (argv.len == 4 && argv[2] == "--json")) && argv[1] == "inspect" {
        let read = fn(path: const u8[:], limit: i64, image: u8[>..]&) -> bool {
            return knix_darwin_file::read_image(path, limit, image);
        };
        exit(knix_inspect::inspect_image(argv[argv.len - 1], read, argv.len == 4));
    }
    if argv.len >= 4 && argv[1] == "run" {
        var i: i64 = 2;
        var limits = knix_limit_calls::SchedulingGrant { timeout_ms: 4000, output_limit_mb: 16 };
        var user = knix_identity_calls::IdentityGrant {};
        var loopback = false;
        var dirs: u8[:][>..] = [];
        var cwd: const u8[:] = "/";
        var input: const u8[:] = "";
        var grants: u8[:][>..] = [];
        var env: u8[:][>..] = [];
        while i < argv.len && argv[i] != "--" {
            if argv[i] == "--ro" && i + 2 < argv.len {
                grants.push(argv[i]);
                grants.push(argv[i + 1]);
                grants.push(argv[i + 2]);
                i += 3;
            } else if (argv[i] == "--ro-dir" || argv[i] == "--rw-dir") && i + 2 < argv.len {
                dirs.push(argv[i]); dirs.push(argv[i + 1]); dirs.push(argv[i + 2]);
                i += 3;
            } else if argv[i] == "--no-timeout" {
                limits.unbounded_timeout = true;
                i += 1;
            } else if i + 1 < argv.len {
                let flag = argv[i];
                let value = argv[i + 1];
                if flag == "--env" && knix_limit_calls::valid_env_entry(value) { env.push(value); }
                else if flag == "--cwd" && value.len > 0 && value[0] == 47 { cwd = value; }
                else if flag == "--stdin" && value.len > 0 && input.len == 0 { input = value; }
                else if flag == "--net" {
                    loopback = value == "loopback";
                    if !loopback && value != "offline" && value != "none" {
                        write_stderr("knix: network mode unavailable on Intel macOS\n");
                        exit(126);
                    }
                } else if flag == "--uid" || flag == "--gid" {
                    if !knix_identity_calls::identity_grant(user, flag, value) { break; }
                } else if !(flag == "--max-procs" || flag == "--max-fds" || flag == "--timeout" ||
                            flag == "--output-limit" || flag == "--mem-limit") ||
                          !knix_limit_calls::grant_option(limits, flag, value) { break; }
                i += 2;
            } else { break; }
        }
        if i + 1 < argv.len && argv[i] == "--" {
            exit(knix_darwin_x64_run::run(argv[i + 1..], grants[..], env[..], dirs[..], cwd, input, limits, user.identity, loopback));
        }
    }
    write_stderr("Usage: knix inspect [--json] ELF\n       knix version|doctor --json\n       knix run [--timeout MS | --no-timeout] [--env KEY=VALUE]... [--ro GUEST_PATH HOST_FILE]... [--ro-dir GUEST HOST]... [--rw-dir GUEST HOST]... [--cwd DIR] [--stdin FILE] [--net offline|loopback] [--uid UID] [--gid GID] [--mem-limit MB] [--max-fds N] [--max-procs N] [--output-limit MB] -- ELF [ARG...]\n");
    exit(2);
}
