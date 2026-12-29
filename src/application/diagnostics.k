import std;
import os;
import shim.elf64;

namespace knix_diagnostics;

// Only constant labels reach the JSON encoder. Do not echo host paths or arguments.
fn describe(command: const u8[:], host: const u8[:], machine: i32) -> i64 {
    if command == "version" {
        write_stdout("{\"schema\":1,\"name\":\"knix\",\"version\":\"0.9.0-dev\"}\n");
        return 0;
    }
    if host == "macos" {
        if machine == knix_elf::X86_64 {
            write_stdout("{\"schema\":1,\"host\":\"macos\",\"backend\":\"seatbelt-x86_64-sfi\",\"machine\":62,\"page_size\":4096,\"execution\":true,\"experimental\":true,\"interpreter\":true,\"network\":false,\"runtime_probe\":false}\n");
            return 0;
        }
        if machine == knix_elf::AARCH64 {
            write_stdout("{\"schema\":1,\"host\":\"macos\",\"backend\":\"seatbelt-aarch64\",\"machine\":183,\"page_size\":16384,\"execution\":true,\"exact_host_pins\":true,\"unbounded_timeout\":true,\"runtime_probe\":false}\n");
            return 0;
        }
        write_stdout("{\"schema\":1,\"host\":\"macos\",\"backend\":\"inspect-only\",\"execution\":false}\n");
        return 0;
    }
    if host == "windows" {
        write_stdout("{\"schema\":1,\"host\":\"windows\",\"backend\":\"appcontainer\",\"machine\":62,\"execution\":true,\"runtime_probe\":false}\n");
        return 0;
    }
    if machine != knix_elf::X86_64 && machine != knix_elf::AARCH64 {
        write_stdout("{\"schema\":1,\"host\":\"linux\",\"execution\":false,\"error\":\"unsupported_host\"}\n");
        return 125;
    }
    write_stdout(str("{\"schema\":1,\"host\":\"linux\",\"backend\":\"ptrace\",\"machine\":", machine,
                     ",\"page_size\":4096,\"execution\":true,\"unbounded_timeout\":true,\"runtime_probe\":false}\n"));
    return 0;
}
