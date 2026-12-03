import knix_core from "./src";
import knix_core.domain.execution.address_space;
import knix_core.platform.linux_worker;

fn main() {
    knix_linux_worker::run(knix_execution::USER_END, knix_execution::ARENA_START,
                           (knix_execution::ARENA_END - knix_execution::ARENA_START) as u32);
    exit(125);
}
