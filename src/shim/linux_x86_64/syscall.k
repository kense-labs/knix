namespace knix_abi;

let SYS_READ: u64 = 0;
let SYS_WRITE: u64 = 1;
let SYS_CLOSE: u64 = 3;
let SYS_FSTAT: u64 = 5;
let SYS_LSEEK: u64 = 8;
let SYS_MMAP: u64 = 9;
let SYS_MPROTECT: u64 = 10;
let SYS_MUNMAP: u64 = 11;
let SYS_RT_SIGACTION: u64 = 13;
let SYS_RT_SIGPROCMASK: u64 = 14;
let SYS_RT_SIGRETURN: u64 = 15;
let SYS_PREAD64: u64 = 17;
let SYS_DUP: u64 = 32;
let SYS_GETPID: u64 = 39;
let SYS_EXIT: u64 = 60;
let SYS_KILL: u64 = 62;
let SYS_RT_SIGPENDING: u64 = 127;
let SYS_SIGALTSTACK: u64 = 131;
let SYS_ARCH_PRCTL: u64 = 158;
let SYS_GETTID: u64 = 186;
let SYS_TKILL: u64 = 200;
let SYS_EXIT_GROUP: u64 = 231;
let SYS_SET_TID_ADDRESS: u64 = 218;
let SYS_TGKILL: u64 = 234;
let SYS_OPENAT: u64 = 257;
let SYS_NEWFSTATAT: u64 = 262;
let ERR_NOENT: i64 = -2;
let ERR_SRCH: i64 = -3;
let ERR_BADF: i64 = -9;
let ERR_NOMEM: i64 = -12;
let ERR_ACCES: i64 = -13;
let ERR_FAULT: i64 = -14;
let ERR_EXIST: i64 = -17;
let ERR_INVAL: i64 = -22;
let ERR_MFILE: i64 = -24;
let ERR_FBIG: i64 = -27;
let ERR_SPIPE: i64 = -29;
let ERR_ROFS: i64 = -30;
let ERR_NAMETOOLONG: i64 = -36;
let ERR_NOSYS: i64 = -38;
let ERR_OVERFLOW: i64 = -75;
let ERR_TIMEDOUT: i32 = -110;

fn exit_status(argument: u64) -> i64 {
    return (argument & 255) as i64;
}
