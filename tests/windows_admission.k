import knix_core from "../src";
import knix_core.domain.execution.address_space;
import knix_core.shim.elf64;
import os;
import std;

fn check(knix: const u8[:], operation: const u8[:], input: const u8[:], expected: i32,
         stdout: const u8[:] = "", grant: const u8[:] = "", argument: const u8[:] = "x") -> bool {
    var packed: u8[>..] = [];
    packed.append(knix);
    packed.push(0);
    packed.append(operation);
    packed.push(0);
    if operation == "run" {
        packed.append(grant);
        packed.append("--\0");
    }
    if input.len != 0 {
        packed.append(input);
        packed.push(0);
    }
    if operation == "run" && argument.len != 0 { packed.append(argument); packed.push(0); }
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

fn check_output(knix: const u8[:], input: const u8[:], expected: const u8[:], status: i32 = 42,
                grant: const u8[:] = "", argument: const u8[:] = "x") -> bool {
    var directory: u8[>..] = [];
    if !temp_dir(directory) { return false; }
    let output = str(directory[..], "/knix-guest-", getpid(), "-", random_seed(), ".stdout");
    defer delete_file(output);
    var observed: u8[>..] = [];
    if !check(knix, "run", input, status, output, grant, argument) || !read_file(output, observed) || observed[..] != expected {
        write_stderr(str("unexpected Windows guest output from ", input, "\n"));
        return false;
    }
    return true;
}

fn check_linking(knix: const u8[:], program: const u8[:], loader: const u8[:], wrong_machine: const u8[:]) -> bool {
    let grant = str("--ro\0/interpreter\0", loader, "\0");
    let wrong_path = str("--ro\0/another-interpreter\0", loader, "\0");
    let wrong_image = str("--ro\0/interpreter\0", wrong_machine, "\0");
    return check(knix, "run", program, 126) && check(knix, "run", program, 126, "", wrong_path) &&
           check(knix, "run", program, 126, "", wrong_image) &&
           check_output(knix, program, "ELF interpreter handoff passed\n", 42, grant, "");
}

fn check_snapshot(knix: const u8[:], program: const u8[:]) -> bool {
    var directory: u8[>..] = [];
    if !temp_dir(directory) { return false; }
    let path = str(directory[..], "/knix-guest-", getpid(), "-", random_seed(), ".input");
    if !write_file(path, "abcdef") { return false; }
    defer delete_file(path);
    let grant = str("--ro\0/input\0", path, "\0");
    return check_output(knix, program, "file contracts passed\n", 0, grant, "/input") &&
           check(knix, "run", program, 99, "", "", "/input");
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
        if segment.file_size < 12 || plan.entry.value != segment.address.value { return false; }
        let begin = segment.file_offset as i64;
        let end = begin + (segment.file_size as i64);
        for i in end - begin { image[begin + i] = 0x90; }
        image[end - 2] = 0x0f;
        image[end - 1] = 0x0b;
        let path = str(directory[..], "/knix-guest-", getpid(), "-", random_seed(), ".elf");
        defer delete_file(path);
        // A short jump into an operand, an original UD2, and a native self-loop.
        let direct = ["\xeb\xff", "\x0f\x0b", "\xeb\xfe"];
        let statuses: i32[3] = [126, 132, 124];
        for i in direct.len {
            image[begin] = direct[i][0];
            image[begin + 1] = direct[i][1];
            if !write_file(path, image[..]) || !check(knix, "run", path, statuses[i]) { return false; }
        }
        // LEA RAX,[RIP+1]; JMP RAX. The computed target falls inside the JMP.
        let indirect: const u8[:] = "\x48\x8d\x05\x01\x00\x00\x00\xff\xe0";
        for byte, i in indirect { image[begin + i] = byte; }
        if !write_file(path, image[..]) || !check(knix, "run", path, 139) { return false; }
        // MOV byte ptr [RIP-7],0x90. The first byte of text is read-execute.
        let text_write: const u8[:] = "\xc6\x05\xf9\xff\xff\xff\x90";
        for byte, i in text_write { image[begin + i] = byte; }
        // Remove the indirect jump after this test instruction.
        image[begin + 7] = 0x90;
        image[begin + 8] = 0x90;
        return write_file(path, image[..]) && check(knix, "run", path, 139);
    }
    return false;
}

fn main() {
    let argv = args();
    if argv.len != 8 {
        write_stderr("Usage: windows-admission-test KNIX STATIC_X86_64 STATIC_AARCH64 DYNAMIC_X86_64 MUSL_X86_64 INTERPRETER FILES_X86_64\n");
        exit(2);
    }
    let knix = argv[1];
    if !check(knix, "inspect", argv[2], 0) || !check(knix, "admit", argv[2], 0) ||
       !check(knix, "admit", argv[3], 126) || !check(knix, "admit", argv[4], 126) ||
       !check(knix, "admit", knix, 126) || !check(knix, "--admission-worker", "", 125) ||
       !check_output(knix, argv[2], "hello from knix\n") || !check_linking(knix, argv[4], argv[6], argv[3]) ||
       !check_output(knix, argv[5], "static C with TLS passed\n") ||
       !check_snapshot(knix, argv[7]) ||
       !check_guest_stops(knix, argv[2]) { exit(1); }
    print("Windows AppContainer ELF admission and execution passed");
}
