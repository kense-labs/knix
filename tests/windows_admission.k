import knix_core from "../src";
import knix_core.domain.execution.address_space;
import knix_core.shim.elf64;
import os;
import std;

fn check(knix: const u8[:], operation: const u8[:], input: const u8[:], expected: i32,
         stdout: const u8[:] = "") -> bool {
    var packed: u8[>..] = [];
    packed.append(knix);
    packed.push(0);
    packed.append(operation);
    packed.push(0);
    if operation == "run" { packed.append("--\0"); }
    if input.len != 0 {
        packed.append(input);
        packed.push(0);
    }
    if operation == "run" { packed.append("x\0"); }
    packed.push(0);
    let child = spawn(packed[..], stdout, "", 10000);
    if child < 0 {
        write_stderr("cannot start Windows user-mode command\n");
        return false;
    }
    let result = wait(child as u64);
    child_close(child as u64);
    if result != expected {
        write_stderr(str("unexpected exit status for ", operation, " ", input, ": ", result, " expected ", expected, "\n"));
        return false;
    }
    return true;
}

fn check_output(knix: const u8[:], input: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    if !temp_dir(directory) { return false; }
    let output = str(directory[..], "/knix-guest-", getpid(), "-", random_seed(), ".stdout");
    defer delete_file(output);
    var observed: u8[>..] = [];
    if !check(knix, "run", input, 42, output) || !read_file(output, observed) || observed[..] != "hello from knix\n" {
        write_stderr("unexpected Windows guest output\n");
        return false;
    }
    return true;
}

fn check_guest_stops(knix: const u8[:], input: const u8[:]) -> bool {
    var image: u8[>..] = [];
    var directory: u8[>..] = [];
    if !read_file(input, image) || !temp_dir(directory) { return false; }
    var plan = knix_execution::LoadPlan {};
    var link = knix_elf::LinkInfo {};
    if knix_elf::plan_elf(image[..], plan, link, knix_elf::EXECUTABLE_BIAS) != 0 { return false; }
    for segment in plan.segments {
        if (segment.permissions & knix_execution::CAN_EXEC) == 0 { continue; }
        if segment.file_size < 4 || plan.entry.value != segment.address.value { return false; }
        let begin = segment.file_offset as i64;
        let end = begin + (segment.file_size as i64);
        for i in end - begin { image[begin + i] = 0x90; }
        image[end - 2] = 0x0f;
        image[end - 1] = 0x0b;
        let path = str(directory[..], "/knix-guest-", getpid(), "-", random_seed(), ".elf");
        defer delete_file(path);
        image[begin] = 0xeb;
        image[begin + 1] = 0xff; // Short jump into its own displacement.
        if !write_file(path, image[..]) || !check(knix, "run", path, 126) { return false; }
        image[begin] = 0x0f;
        image[begin + 1] = 0x0b; // An original UD2 is a guest fault.
        if !write_file(path, image[..]) || !check(knix, "run", path, 132) { return false; }
        image[begin] = 0xeb;
        image[begin + 1] = 0xfe; // A direct self-loop tests the job deadline.
        return write_file(path, image[..]) && check(knix, "run", path, 124);
    }
    return false;
}

fn main() {
    let argv = args();
    if argv.len != 5 {
        write_stderr("Usage: windows-admission-test KNIX STATIC_X86_64 STATIC_AARCH64 DYNAMIC_X86_64\n");
        exit(2);
    }
    let knix = argv[1];
    if !check(knix, "inspect", argv[2], 0) || !check(knix, "admit", argv[2], 0) ||
       !check(knix, "admit", argv[3], 126) || !check(knix, "admit", argv[4], 126) ||
       !check(knix, "admit", knix, 126) || !check(knix, "--admission-worker", "", 125) ||
       !check_output(knix, argv[2]) || !check(knix, "run", argv[4], 126) ||
       !check_guest_stops(knix, argv[2]) { exit(1); }
    print("Windows AppContainer ELF admission and execution passed");
}
