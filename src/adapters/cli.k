import std;
import os;
import application.inspect;
import application.run;

namespace knix_cli;

let USAGE: const u8[:] = "Usage: knix inspect ELF\n       knix run [--ro GUEST_PATH HOST_FILE]... -- ELF [ARG...]\n";

fn dispatch<Read, Run>(read: Read, run: Run) -> i64 {
    let argv = args();
    if argv.len == 2 && (argv[1] == "--help" || argv[1] == "-h") {
        write_stdout(USAGE);
        return 0;
    }
    if argv.len == 3 && argv[1] == "inspect" { return knix_inspect::inspect_image(argv[2], read); }
    if argv.len >= 4 && argv[1] == "run" {
        var i = 2;
        var inputs: u8[:][>..] = [];
        while i + 2 < argv.len && argv[i] == "--ro" {
            inputs.push(argv[i + 1]);
            inputs.push(argv[i + 2]);
            i += 3;
        }
        if i + 1 < argv.len && argv[i] == "--" {
            return run(argv[i + 1..], inputs[..]);
        }
    }
    write_stderr(USAGE);
    return 2;
}

fn main_cli<Read, Fork>(machine: i32, read: Read, fork: Fork) -> i64 {
    let run = fn[machine: i32, read: Read, fork: Fork](argv: u8[:][:], inputs: u8[:][:]) -> i64 {
        return knix_run::run_with_standard_streams(argv, inputs, machine, read, fork);
    };
    return dispatch(read, run);
}

fn inspect_cli<Read>(read: Read) -> i64 {
    let run = fn(_argv: u8[:][:], _inputs: u8[:][:]) -> i64 {
        return knix_run::unavailable();
    };
    return dispatch(read, run);
}
