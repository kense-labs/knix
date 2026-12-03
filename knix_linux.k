import knix_core from "./src";
import knix_core.adapters.cli;
import knix_core.platform.linux_kernel;
import knix_core.platform.native;

extern fn getpagesize() -> i32;

fn main() {
    let machine = if getpagesize() == 4096 { knix_linux_kernel::machine() } else { 0 };
    let read = fn(path: const u8[:], limit: i64, image: u8[>..]&) -> bool {
        return knix_platform::read_linux_image(path, limit, image);
    };
    exit(knix_cli::main_cli(machine, read));
}
