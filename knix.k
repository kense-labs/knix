import knix_core from "./src";
import knix_core.adapters.cli;
import knix_core.platform.linux_startup;
import knix_core.platform.native;

fn main() {
    let read = fn(path: const u8[:], limit: i64, image: u8[>..]&) -> bool {
        return knix_platform::read_image(path, limit, image);
    };
    let fork = fn() -> i32 { return knix_linux_startup::knix_linux_worker_fork(); };
    exit(knix_cli::main_cli(knix_platform::knix_native_machine(), read, fork));
}
