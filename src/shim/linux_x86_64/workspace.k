namespace knix_workspace_abi;

let O_ACCMODE: u64 = 3;
let O_CREAT: u64 = 0x40;
let O_EXCL: u64 = 0x80;
let O_TRUNC: u64 = 0x200;
let O_APPEND: u64 = 0x400;
let O_DIRECTORY: u64 = 0x10000;
let O_NOFOLLOW: u64 = 0x20000;
let O_CLOEXEC: u64 = 0x80000;
let O_NONBLOCK: u64 = 0x800;
let O_LARGEFILE: u64 = 0x8000;
let O_PATH: u64 = 0x200000;
let PATH_FLAGS = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
let OPEN_FLAGS = O_ACCMODE | O_CREAT | O_EXCL | O_TRUNC | O_APPEND | O_DIRECTORY |
                 O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_LARGEFILE;

fn permits_open(flags: u64) -> bool {
    if (flags & O_PATH) != 0 { return (flags & ~PATH_FLAGS) == 0; }
    return (flags & ~OPEN_FLAGS) == 0 && (flags & O_ACCMODE) != O_ACCMODE &&
           (flags & (O_CREAT | O_DIRECTORY)) != (O_CREAT | O_DIRECTORY);
}
