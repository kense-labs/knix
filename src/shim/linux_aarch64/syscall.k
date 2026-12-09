import shim.linux_x86_64.syscall;

namespace knix_arm64;

struct Syscall {
    number: u64,
    operation: u64,
}

let CALLS = [
    Syscall { 17, knix_abi::SYS_GETCWD },
    Syscall { 19, knix_abi::SYS_EVENTFD2 },
    Syscall { 20, knix_abi::SYS_EPOLL_CREATE1 },
    Syscall { 21, knix_abi::SYS_EPOLL_CTL },
    Syscall { 22, knix_abi::SYS_EPOLL_PWAIT },
    Syscall { 23, knix_abi::SYS_DUP },
    Syscall { 24, knix_abi::SYS_DUP3 },
    Syscall { 25, knix_abi::SYS_FCNTL },
    Syscall { 29, knix_abi::SYS_IOCTL },
    Syscall { 34, knix_abi::SYS_MKDIRAT },
    Syscall { 35, knix_abi::SYS_UNLINKAT },
    Syscall { 36, knix_abi::SYS_SYMLINKAT },
    Syscall { 37, knix_abi::SYS_LINKAT },
    Syscall { 38, knix_abi::SYS_RENAMEAT },
    Syscall { 43, knix_abi::SYS_STATFS },
    Syscall { 44, knix_abi::SYS_FSTATFS },
    Syscall { 45, knix_abi::SYS_TRUNCATE },
    Syscall { 46, knix_abi::SYS_FTRUNCATE },
    Syscall { 48, knix_abi::SYS_FACCESSAT },
    Syscall { 49, knix_abi::SYS_CHDIR },
    Syscall { 50, knix_abi::SYS_FCHDIR },
    Syscall { 52, knix_abi::SYS_FCHMOD },
    Syscall { 53, knix_abi::SYS_FCHMODAT },
    Syscall { 56, knix_abi::SYS_OPENAT },
    Syscall { 57, knix_abi::SYS_CLOSE },
    Syscall { 59, knix_abi::SYS_PIPE2 },
    Syscall { 61, knix_abi::SYS_GETDENTS64 },
    Syscall { 62, knix_abi::SYS_LSEEK },
    Syscall { 63, knix_abi::SYS_READ },
    Syscall { 64, knix_abi::SYS_WRITE },
    Syscall { 65, knix_abi::SYS_READV },
    Syscall { 66, knix_abi::SYS_WRITEV },
    Syscall { 67, knix_abi::SYS_PREAD64 },
    Syscall { 68, knix_abi::SYS_PWRITE64 },
    Syscall { 72, knix_abi::SYS_PSELECT6 },
    Syscall { 73, knix_abi::SYS_PPOLL },
    Syscall { 78, knix_abi::SYS_READLINKAT },
    Syscall { 79, knix_abi::SYS_NEWFSTATAT },
    Syscall { 80, knix_abi::SYS_FSTAT },
    Syscall { 82, knix_abi::SYS_FSYNC },
    Syscall { 83, knix_abi::SYS_FDATASYNC },
    Syscall { 85, knix_abi::SYS_TIMERFD_CREATE },
    Syscall { 86, knix_abi::SYS_TIMERFD_SETTIME },
    Syscall { 87, knix_abi::SYS_TIMERFD_GETTIME },
    Syscall { 88, knix_abi::SYS_UTIMENSAT },
    Syscall { 93, knix_abi::SYS_EXIT },
    Syscall { 94, knix_abi::SYS_EXIT_GROUP },
    Syscall { 96, knix_abi::SYS_SET_TID_ADDRESS },
    Syscall { 98, knix_abi::SYS_FUTEX },
    Syscall { 99, knix_abi::SYS_SET_ROBUST_LIST },
    Syscall { 100, knix_abi::SYS_GET_ROBUST_LIST },
    Syscall { 101, knix_abi::SYS_NANOSLEEP },
    Syscall { 113, knix_abi::SYS_CLOCK_GETTIME },
    Syscall { 115, knix_abi::SYS_CLOCK_NANOSLEEP },
    Syscall { 118, knix_abi::SYS_SCHED_SETPARAM },
    Syscall { 119, knix_abi::SYS_SCHED_SETSCHEDULER },
    Syscall { 120, knix_abi::SYS_SCHED_GETSCHEDULER },
    Syscall { 121, knix_abi::SYS_SCHED_GETPARAM },
    Syscall { 122, knix_abi::SYS_SCHED_SETAFFINITY },
    Syscall { 123, knix_abi::SYS_SCHED_GETAFFINITY },
    Syscall { 124, knix_abi::SYS_SCHED_YIELD },
    Syscall { 125, knix_abi::SYS_SCHED_GET_PRIORITY_MAX },
    Syscall { 126, knix_abi::SYS_SCHED_GET_PRIORITY_MIN },
    Syscall { 127, knix_abi::SYS_SCHED_RR_GET_INTERVAL },
    Syscall { 129, knix_abi::SYS_KILL },
    Syscall { 130, knix_abi::SYS_TKILL },
    Syscall { 131, knix_abi::SYS_TGKILL },
    Syscall { 132, knix_abi::SYS_SIGALTSTACK },
    Syscall { 134, knix_abi::SYS_RT_SIGACTION },
    Syscall { 135, knix_abi::SYS_RT_SIGPROCMASK },
    Syscall { 136, knix_abi::SYS_RT_SIGPENDING },
    Syscall { 139, knix_abi::SYS_RT_SIGRETURN },
    Syscall { 140, knix_abi::SYS_SETPRIORITY },
    Syscall { 141, knix_abi::SYS_GETPRIORITY },
    Syscall { 143, knix_abi::SYS_SETREGID },
    Syscall { 144, knix_abi::SYS_SETGID },
    Syscall { 145, knix_abi::SYS_SETREUID },
    Syscall { 146, knix_abi::SYS_SETUID },
    Syscall { 147, knix_abi::SYS_SETRESUID },
    Syscall { 148, knix_abi::SYS_GETRESUID },
    Syscall { 149, knix_abi::SYS_SETRESGID },
    Syscall { 150, knix_abi::SYS_GETRESGID },
    Syscall { 151, knix_abi::SYS_SETFSUID },
    Syscall { 152, knix_abi::SYS_SETFSGID },
    Syscall { 155, knix_abi::SYS_GETPGID },
    Syscall { 156, knix_abi::SYS_GETSID },
    Syscall { 158, knix_abi::SYS_GETGROUPS },
    Syscall { 159, knix_abi::SYS_SETGROUPS },
    Syscall { 160, knix_abi::SYS_UNAME },
    Syscall { 163, knix_abi::SYS_GETRLIMIT },
    Syscall { 164, knix_abi::SYS_SETRLIMIT },
    Syscall { 165, knix_abi::SYS_GETRUSAGE },
    Syscall { 166, knix_abi::SYS_UMASK },
    Syscall { 167, knix_abi::SYS_PRCTL },
    Syscall { 168, knix_abi::SYS_GETCPU },
    Syscall { 169, knix_abi::SYS_GETTIMEOFDAY },
    Syscall { 172, knix_abi::SYS_GETPID },
    Syscall { 173, knix_abi::SYS_GETPPID },
    Syscall { 174, knix_abi::SYS_GETUID },
    Syscall { 175, knix_abi::SYS_GETEUID },
    Syscall { 176, knix_abi::SYS_GETGID },
    Syscall { 177, knix_abi::SYS_GETEGID },
    Syscall { 178, knix_abi::SYS_GETTID },
    Syscall { 179, knix_abi::SYS_SYSINFO },
    Syscall { 215, knix_abi::SYS_MUNMAP },
    Syscall { 220, knix_abi::SYS_CLONE },
    Syscall { 222, knix_abi::SYS_MMAP },
    Syscall { 226, knix_abi::SYS_MPROTECT },
    Syscall { 261, knix_abi::SYS_PRLIMIT64 },
    Syscall { 274, knix_abi::SYS_SCHED_SETATTR },
    Syscall { 275, knix_abi::SYS_SCHED_GETATTR },
    Syscall { 276, knix_abi::SYS_RENAMEAT2 },
    Syscall { 278, knix_abi::SYS_GETRANDOM },
    Syscall { 291, knix_abi::SYS_STATX },
    Syscall { 435, knix_abi::SYS_CLONE3 },
    Syscall { 439, knix_abi::SYS_FACCESSAT2 },
    Syscall { 441, knix_abi::SYS_EPOLL_PWAIT2 },
    Syscall { 449, knix_abi::SYS_FUTEX_WAITV },
    Syscall { 452, knix_abi::SYS_FCHMODAT2 },
    Syscall { 454, knix_abi::SYS_FUTEX_WAKE },
    Syscall { 455, knix_abi::SYS_FUTEX_WAIT },
    Syscall { 456, knix_abi::SYS_FUTEX_REQUEUE },
];

fn operation(number: u64) -> u64 {
    for call in CALLS {
        if call.number == number { return call.operation; }
    }
    return 0xffffffffffffffff;
}

fn number(operation: u64) -> u64 {
    for call in CALLS {
        if call.operation == operation { return call.number; }
    }
    return 0xffffffffffffffff;
}

fn decode(frame: u64[:]) {
    frame[0] = operation(frame[0]);
    if frame[0] == knix_abi::SYS_CLONE {
        let tls = frame[4];
        frame[4] = frame[5];
        frame[5] = tls;
    }
}
