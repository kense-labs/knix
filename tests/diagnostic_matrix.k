// Exercise the shared macOS doctor formatter even on non-Apple hosts.
import knix_core;
import knix_core.application.diagnostics;

fn main() {
    let _ = knix_diagnostics::describe("doctor", "macos", 62);
    let _ = knix_diagnostics::describe("doctor", "macos", 183);
    let _ = knix_diagnostics::describe("doctor", "macos", 0);
}
