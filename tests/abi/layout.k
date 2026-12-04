import os;
import std;
import knix_core from "../../src";
import knix_core.platform.darwin_file;
import knix_core.platform.host_file;
import knix_core.platform.linux_audit;
import knix_core.platform.linux_kernel;
import knix_core.platform.linux_seccomp;

fn expect(expression: const u8[:], expected: i64) {
    write_stdout(str("_Static_assert(", expression, " == ", expected, ", \"", expression, "\");\n"));
}

fn size(name: const u8[:], expected: i64) { expect(str("sizeof(", name, ")"), expected); }

fn offset(name: const u8[:], member: const u8[:], expected: i64) {
    expect(str("offsetof(", name, ", ", member, ")"), expected);
}

fn darwin() {
    write_stdout("""
        #include <errno.h>
        #include <fcntl.h>
        #include <stddef.h>
        #include <sys/stat.h>

        """);
    expect("O_RDONLY", 0);
    expect("(O_CLOEXEC | O_NOCTTY | O_NONBLOCK)", knix_darwin_file::OPEN_READ);
    expect("O_CLOEXEC", 0x01000000);
    expect("O_NOCTTY", 0x00020000);
    expect("O_NONBLOCK", 4);
    expect("S_IFMT", knix_host_file::TYPE_MASK);
    expect("S_IFREG", knix_host_file::REGULAR);
    expect("EINTR", -knix_host_file::ERR_INTR);
    size("errno", 4);
    size("struct stat", 144);
    offset("struct stat", "st_mode", 4);
    size("mode_t", 2);
    offset("struct stat", "st_size", 96);
    size("off_t", 8);
}

fn startup_numbers(pread: i64, sendfile: i64, prlimit: i64, prctl: i64, architecture: u32) {
    let abi = knix_seccomp::linux_abi(architecture);
    expect("SYS_pread64", pread);
    expect("SYS_sendfile", sendfile);
    expect("SYS_prlimit64", prlimit);
    expect("SYS_prctl", prctl);
    expect("SYS_mmap", abi.mmap);
    expect("SYS_mprotect", abi.mprotect);
    expect("SYS_sigaltstack", abi.sigaltstack);
}

fn linux() {
    write_stdout("""
        #define _GNU_SOURCE
        #include <fcntl.h>
        #include <linux/filter.h>
        #include <linux/seccomp.h>
        #include <signal.h>
        #include <stddef.h>
        #include <stdint.h>
        #include <sys/mman.h>
        #include <sys/prctl.h>
        #include <sys/ptrace.h>
        #include <sys/resource.h>
        #include <sys/syscall.h>

        """);
    size("struct sock_filter", 8);
    expect("BPF_MAXINSNS", 4096);
    size("struct sock_fprog", 16);
    offset("struct sock_fprog", "len", 0);
    size("((struct sock_fprog *)0)->len", 2);
    offset("struct sock_fprog", "filter", 8);
    expect("PTRACE_TRACEME", 0);
    size("off_t", 8);
    size("struct rlimit", 16);
    offset("struct rlimit", "rlim_max", 8);
    expect("RLIMIT_CPU", 0);
    expect("RLIMIT_NOFILE", 7);
    expect("RLIMIT_AS", 9);
    expect("O_CLOEXEC", knix_linux_kernel::CLOSE_ON_EXEC as i64);
    expect("PROT_READ", 1);
    expect("PROT_WRITE", 2);
    expect("MAP_PRIVATE", 2);
    expect("MAP_ANONYMOUS", 0x20);
    expect("MAP_FIXED_NOREPLACE", 0x100000);
    expect("PR_SET_PDEATHSIG", 1);
    size("stack_t", 24);
    offset("stack_t", "ss_sp", 0);
    offset("stack_t", "ss_flags", 8);
    offset("stack_t", "ss_size", 16);
    expect("SS_DISABLE", 2);
    expect("PR_SET_SECCOMP", 22);
    expect("SECCOMP_MODE_FILTER", 2);
    offset("struct seccomp_data", "nr", knix_seccomp::CALL_NUMBER);
    offset("struct seccomp_data", "arch", knix_seccomp::ARCHITECTURE);
    offset("struct seccomp_data", "args", knix_seccomp::ADDRESS);
    write_stdout("#if defined(__aarch64__)\n");
    startup_numbers(67, 71, 261, 167, knix_linux_audit::AARCH64);
    write_stdout("#elif defined(__x86_64__)\n");
    startup_numbers(17, 40, 302, 157, knix_linux_audit::X86_64);
    write_stdout("#else\n#error Knix bootstrap requires AArch64 or x86-64\n#endif\n");
}

fn main() {
    let argv = args();
    if argv.len == 2 && argv[1] == "darwin" { darwin(); }
    else if argv.len == 2 && argv[1] == "linux" { linux(); }
    else { exit(2); }
}
