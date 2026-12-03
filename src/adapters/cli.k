import std;
import os;
import application.inspect;
import application.run;

namespace knix_cli;

let USAGE: const u8[:] = "Usage: knix inspect ELF\n       knix run [--ro GUEST_PATH HOST_FILE]... -- ELF [ARG...]\n";

fn main_cli() -> i64 {
    let argv = args();
    if argv.len == 2 && (argv[1] == "--help" || argv[1] == "-h") {
        write_stdout(USAGE);
        return 0;
    }
    if argv.len == 3 && argv[1] == "inspect" { return knix_inspect::inspect_image(argv[2]); }
    if argv.len >= 4 && argv[1] == "run" {
        var i = 2;
        var inputs: u8[:][>..] = [];
        while i + 2 < argv.len && argv[i] == "--ro" {
            inputs.push(argv[i + 1]);
            inputs.push(argv[i + 2]);
            i += 3;
        }
        if i + 1 < argv.len && argv[i] == "--" {
            return knix_run::run_with_standard_streams(argv[i + 1..], inputs);
        }
    }
    write_stderr(USAGE);
    return 2;
}
