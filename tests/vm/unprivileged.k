import os;
import knix_core from "../../src";
import knix_core.platform.linux_kernel;

extern fn knix_linux_environment() -> u64;

let UNPRIVILEGED_ID: u64 = 1000;

fn main() {
    let arguments = args();
    let setgroups = knix_linux_kernel::number(116, 159);
    let setgid = knix_linux_kernel::number(106, 144);
    let setuid = knix_linux_kernel::number(105, 146);
    if arguments.len < 2 || knix_linux_kernel::invoke(setgroups, 0) < 0 ||
       knix_linux_kernel::invoke(setgid, UNPRIVILEGED_ID) < 0 ||
       knix_linux_kernel::invoke(setuid, UNPRIVILEGED_ID) < 0 { exit(127); }

    var text: u8[>..] = [];
    var offsets: i64[>..] = [];
    for argument in arguments[1..] {
        offsets.push(text.len);
        text.append(argument);
        text.push(0);
    }
    var argv: u64[>..] = [];
    for offset in offsets { argv.push(knix_linux_kernel::buffer_address(text[offset..])); }
    argv.push(0);
    let path = knix_linux_kernel::buffer_address(text[..]);
    let vector = knix_linux_kernel::buffer_address(bytes_of(argv[..]));
    knix_linux_kernel::invoke(knix_linux_kernel::number(59, 221), path, vector, knix_linux_environment());
    exit(127);
}
