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
        #include <sys/socket.h>
        #include <sys/uio.h>

        """);
    size("struct msghdr",48);
    offset("struct msghdr","msg_iov",16);
    offset("struct msghdr","msg_iovlen",24);
    offset("struct msghdr","msg_control",32);
    offset("struct msghdr","msg_controllen",40);
    offset("struct msghdr","msg_flags",44);
    size("struct cmsghdr",12);
    size("struct iovec",16);
    expect("SCM_RIGHTS",1);
    expect("SOL_SOCKET",65535);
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

fn controller_numbers(values: const i64[:]) {
    let names = ["SYS_ptrace", "SYS_wait4", "SYS_kill", "SYS_tgkill", "SYS_process_vm_readv", "SYS_process_vm_writev",
                 "SYS_readlinkat", "SYS_setpgid", "SYS_fcntl", "SYS_dup3", "SYS_close", "SYS_rt_sigaction",
                 "SYS_rt_sigprocmask", "SYS_execve", "SYS_pipe2", "SYS_ppoll", "SYS_sendto", "SYS_splice",
                 "SYS_nanosleep", "SYS_rt_sigtimedwait", "SYS_clock_gettime", "SYS_openat", "SYS_memfd_create",
                 "SYS_write", "SYS_pread64", "SYS_fstat"];
    assert(names.len == values.len);
    for i in names.len { expect(names[i], values[i]); }
}

fn controller() {
    let ptrace_requests = ["PTRACE_CONT", "PTRACE_SYSCALL", "PTRACE_SETOPTIONS", "PTRACE_GETEVENTMSG", "PTRACE_GETSIGINFO",
                           "PTRACE_SETSIGINFO", "PTRACE_GETREGSET", "PTRACE_SETREGSET", "PTRACE_PEEKSIGINFO",
                           "PTRACE_GETSIGMASK", "PTRACE_SETSIGMASK", "PTRACE_GET_SYSCALL_INFO"];
    let numbers: i64[12] = [7, 24, 0x4200, 0x4201, 0x4202, 0x4203, 0x4204, 0x4205, 0x4209, 0x420a, 0x420b, 0x420e];
    for i in numbers.len { expect(ptrace_requests[i], numbers[i]); }
    expect("PTRACE_SYSEMU", 31);
    expect("(PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXIT)", 0x100049);
    size("unsigned long", 8);
    expect("NT_PRSTATUS", 1);
    expect("NT_ARM_TLS", 0x401);
    expect("NT_ARM_SYSTEM_CALL", 0x404);
    size("struct iovec", 16);
    offset("struct iovec", "iov_base", 0);
    offset("struct iovec", "iov_len", 8);
    expect("__WALL", 0x40000000);
    expect("WNOHANG", 1);
    expect("SIGCHLD", 17);
    expect("SIG_BLOCK", 0);
    expect("SIG_UNBLOCK", 1);
    expect("SA_NOCLDSTOP", 1);
    expect("SA_NOCLDWAIT", 2);
    expect("SYS_close_range", 436);
    expect("AT_FDCWD", -100);
    expect("F_SETFD", 2);
    expect("SIG_SETMASK", 2);
    expect("RLIMIT_CORE", 4);
    expect("PR_SET_NO_NEW_PRIVS", 38);
    expect("O_NONBLOCK", 0x800);
    expect("O_NOCTTY", 0x100);
    expect("POLLOUT", 4);
    expect("MSG_DONTWAIT", 0x40);
    expect("MSG_NOSIGNAL", 0x4000);
    expect("SPLICE_F_NONBLOCK", 2);
    expect("SIGPIPE", 13);
    size("struct pollfd", 8);
    offset("struct pollfd", "events", 4);
    offset("struct pollfd", "revents", 6);
    expect("CLOCK_MONOTONIC", 1);
    size("struct timespec", 16);
    offset("struct timespec", "tv_nsec", 8);
    size("pid_t", 4);
    size("errno", 4);
    expect("ENOSYS", 38);
    size("siginfo_t", 128);
    offset("siginfo_t", "si_signo", 0);
    offset("siginfo_t", "si_errno", 4);
    offset("siginfo_t", "si_code", 8);
    offset("siginfo_t", "si_pid", 16);
    offset("siginfo_t", "si_uid", 20);
    offset("siginfo_t", "si_value", 24);
    expect("SI_USER", 0);
    expect("SI_QUEUE", -1);
    expect("SI_TKILL", -6);
    expect("SIGSTOP", 19);
    expect("SIGKILL", 9);
    expect("SIGTRAP", 5);
    expect("SI_KERNEL", 128);
    expect("TRAP_BRKPT", 1);
    size("struct ptrace_peeksiginfo_args", 16);
    offset("struct ptrace_peeksiginfo_args", "off", 0);
    offset("struct ptrace_peeksiginfo_args", "flags", 8);
    offset("struct ptrace_peeksiginfo_args", "nr", 12);
    expect("PTRACE_PEEKSIGINFO_SHARED", 1);
    offset("struct ptrace_syscall_info", "op", 0);
    offset("struct ptrace_syscall_info", "arch", 4);
    offset("struct ptrace_syscall_info", "instruction_pointer", 8);
    offset("struct ptrace_syscall_info", "stack_pointer", 16);
    offset("struct ptrace_syscall_info", "entry.nr", 24);
    offset("struct ptrace_syscall_info", "entry.args", 32);
    size("((struct ptrace_syscall_info *)0)->entry.args", 48);
    offset("struct ptrace_syscall_info", "exit.rval", 24);
    size("((struct ptrace_syscall_info *)0)->exit.rval", 8);
    expect("PTRACE_SYSCALL_INFO_ENTRY", 1);
    expect("PTRACE_SYSCALL_INFO_EXIT", 2);
    expect("S_IFMT", 0xf000);
    expect("S_IFREG", 0x8000);
    expect("S_IFIFO", 0x1000);
    expect("S_IFSOCK", 0xc000);
    expect("S_IFCHR", 0x2000);
    expect("F_ADD_SEALS", 1033);
    expect("F_GET_SEALS", 1034);
    expect("MFD_CLOEXEC", 1);
    expect("MFD_ALLOW_SEALING", 2);

    write_stdout("#if defined(__aarch64__)\n#include <asm/ptrace.h>\n");
    controller_numbers([117, 260, 129, 131, 270, 271, 78, 154, 25, 24, 57, 134, 135, 221, 59, 73, 206, 76,
                        101, 137, 113, 56, 279, 64, 67, 80]);
    size("struct user_pt_regs", 272);
    offset("struct user_pt_regs", "regs", 0);
    offset("struct user_pt_regs", "sp", 31 * 8);
    offset("struct user_pt_regs", "pc", 32 * 8);
    size("struct stat", 128);
    offset("struct stat", "st_mode", 16);
    offset("struct stat", "st_uid", 24);
    expect("SYS_mkdirat", 34);
    expect("SYS_fchmod", 52);
    expect("SYS_renameat", 38);
    expect("SYS_unlinkat", 35);
    expect("SYS_geteuid", 175);
    expect("SYS_mincore", 232);
    expect("SYS_madvise", 233);
    expect("SYS_read", 63);
    expect("O_DIRECTORY", 0x4000);
    expect("O_NOFOLLOW", 0x8000);
    write_stdout("#elif defined(__x86_64__)\n#include <sys/user.h>\n");
    controller_numbers([101, 61, 62, 234, 310, 311, 267, 109, 72, 292, 3, 13, 14, 59, 293, 271, 44, 275,
                        35, 128, 228, 257, 319, 1, 17, 5]);
    expect("PTRACE_POKEUSER", 6);
    size("struct user_regs_struct", 216);
    let registers = ["r15", "rdi", "rsi", "rdx", "r10", "r8", "r9", "rax", "orig_rax", "rip", "eflags", "rsp", "fs_base", "gs_base"];
    let words = [0, 14, 13, 12, 7, 9, 8, 10, 15, 16, 18, 19, 21, 22];
    for i in words.len { offset("struct user_regs_struct", registers[i], words[i] * 8); }
    size("struct stat", 144);
    offset("struct stat", "st_mode", 24);
    offset("struct stat", "st_uid", 28);
    expect("SYS_mkdirat", 258);
    expect("SYS_fchmod", 91);
    expect("SYS_renameat", 264);
    expect("SYS_unlinkat", 263);
    expect("SYS_geteuid", 107);
    expect("SYS_mincore", 27);
    expect("SYS_madvise", 28);
    expect("SYS_read", 0);
    expect("O_DIRECTORY", 0x10000);
    expect("O_NOFOLLOW", 0x20000);
    write_stdout("#endif\n");
    offset("struct stat", "st_size", 48);
}

fn linux() {
    write_stdout("""
        #define _GNU_SOURCE
        #include <elf.h>
        #include <errno.h>
        #include <fcntl.h>
        #include <linux/filter.h>
        #include <linux/memfd.h>
        #include <linux/seccomp.h>
        #include <poll.h>
        #include <signal.h>
        #include <stddef.h>
        #include <stdint.h>
        #include <sys/mman.h>
        #include <sys/prctl.h>
        #include <sys/ptrace.h>
        #include <sys/resource.h>
        #include <sys/socket.h>
        #include <sys/stat.h>
        #include <sys/syscall.h>
        #include <sys/uio.h>
        #include <sys/wait.h>
        #include <time.h>
        #include <linux/ptrace.h>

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
    controller();
}

fn main() {
    let argv = args();
    if argv.len == 2 && argv[1] == "darwin" { darwin(); }
    else if argv.len == 2 && argv[1] == "linux" { linux(); }
    else { exit(2); }
}
