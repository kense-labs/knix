import knix_core from "./src";
import knix_core.application.inspect;
import knix_core.application.windows_admission;
import knix_core.domain.execution.address_space;
import knix_core.platform.windows_admission;
import std;
import os;

let REPLY_WORDS: i64 = knix_windows_admission::REPLY_WORDS;
let ADMISSION_TIMEOUT_MS: u32 = 5000;
let USAGE: const u8[:] = "Usage: knix inspect ELF\n       knix admit ELF\n";

fn worker() -> i64 {
    var image: u8[>..] = [];
    if !knix_windows_admission::worker_read_image(knix_execution::MAX_IMAGE_BYTES, image) { return 125; }
    var reply: u64[REPLY_WORDS] = [0; REPLY_WORDS];
    knix_windows_image::inspect_static_image(image, reply[..]);
    return if knix_windows_admission::worker_reply(reply[..]) { 0 } else { 125 };
}

fn inspect_or_admit(path: const u8[:], inspecting: bool) -> i64 {
    var image: u8[>..] = [];
    if !knix_windows_admission::read_image(path, knix_execution::MAX_IMAGE_BYTES, image) {
        write_stderr("knix: cannot read ELF image\n");
        return if inspecting { 2 } else { 126 };
    }
    if inspecting { return knix_inspect::inspect_bytes(image[..]); }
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

fn main() {
    let argv = args();
    if argv.len == 2 && argv[1] == "--admission-worker" { exit(worker()); }
    if argv.len == 3 && (argv[1] == "admit" || argv[1] == "inspect") { exit(inspect_or_admit(argv[2], argv[1] == "inspect")); }
    if argv.len == 2 && (argv[1] == "--help" || argv[1] == "-h") {
        write_stdout(USAGE);
        exit(0);
    }
    write_stderr(USAGE);
    exit(2);
}
