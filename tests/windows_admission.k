import os;
import std;

fn check(knix: const u8[:], operation: const u8[:], input: const u8[:], expected: i32) {
    var packed: u8[>..] = [];
    packed.append(knix);
    packed.push(0);
    packed.append(operation);
    packed.push(0);
    if input.len != 0 {
        packed.append(input);
        packed.push(0);
    }
    packed.push(0);
    let child = spawn(packed[..], "", "", 10000);
    if child < 0 {
        write_stderr("cannot start Windows admission command\n");
        exit(1);
    }
    let result = wait(child as u64);
    child_close(child as u64);
    if result != expected {
        write_stderr(str("unexpected Windows admission exit status ", result, " expected ", expected, "\n"));
        exit(1);
    }
}

fn main() {
    let argv = args();
    if argv.len != 5 {
        write_stderr("Usage: windows-admission-test KNIX STATIC_X86_64 STATIC_AARCH64 DYNAMIC_X86_64\n");
        exit(2);
    }
    let knix = argv[1];
    check(knix, "inspect", argv[2], 0);
    check(knix, "admit", argv[2], 0);
    check(knix, "admit", argv[3], 126);
    check(knix, "admit", argv[4], 126);
    check(knix, "admit", knix, 126);
    check(knix, "--admission-worker", "", 125);
    print("Windows AppContainer ELF admission passed");
}
