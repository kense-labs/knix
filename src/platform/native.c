#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <windows.h>
#else
#include <unistd.h>
#endif

#include "slices.h"

#if !defined(KNIX_QEMU_TEST_TRANSPORT) && !defined(KNIX_LINUX_NATIVE_BUILD)
int32_t knix_native_partition(void) { return 0; }
int64_t knix_partition_monotonic_ms(void) { return -ENOSYS; }

int64_t knix_partition_start(struct knix_bytes ram, int64_t ram_size, struct knix_words registers, int64_t deadline) {
    (void)ram; (void)ram_size; (void)registers; (void)deadline;
    return -ENOSYS;
}

int64_t knix_partition_memory(int32_t pid, int32_t change_pages) {
    (void)pid; (void)change_pages;
    return -ENOSYS;
}

int32_t knix_partition_transfer(int32_t pid, int64_t offset, struct knix_bytes out,
                                struct knix_bytes input, int32_t writing) {
    (void)pid; (void)offset; (void)out; (void)input; (void)writing;
    return -ENOSYS;
}

int32_t knix_partition_get_context(int32_t pid, struct knix_words regs, struct knix_bytes float_state) {
    (void)pid; (void)regs; (void)float_state;
    return -ENOSYS;
}

int32_t knix_partition_enter_context(int32_t pid, struct knix_words regs, struct knix_bytes float_state) {
    (void)pid; (void)regs; (void)float_state;
    return -ENOSYS;
}
#endif

#if !defined(KNIX_LINUX_NATIVE_BUILD)
int32_t knix_portable_host(void) {
#if defined(_WIN32)
    return 2;
#elif defined(__APPLE__)
    return 1;
#else
    return 0;
#endif
}

#if defined(_WIN32)
_Static_assert(GENERIC_READ == 0x80000000u && FILE_SHARE_READ == 1 && FILE_SHARE_DELETE == 4 && FILE_TYPE_DISK == 1,
               "K Win32 file ABI");
#elif defined(__APPLE__)
_Static_assert(O_RDONLY == 0 && O_CLOEXEC == 0x01000000 && O_NOCTTY == 0x00020000 && O_NONBLOCK == 4,
               "K Darwin image open flags");
#endif

uint64_t knix_portable_open(const uint8_t *path, uint32_t access, uint32_t share) {
#if defined(_WIN32)
    HANDLE file = CreateFileA((const char *)path, access, share, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    return file == INVALID_HANDLE_VALUE ? UINT64_MAX : (uintptr_t)file;
#else
    (void)share;
#if !defined(__APPLE__) && !defined(__linux__)
    access = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
#endif
    int file = open((const char *)path, (int)access);
    return file < 0 ? UINT64_MAX : (uint64_t)file;
#endif
}

int32_t knix_portable_metadata(uint64_t file, uint32_t *kind, int64_t *size) {
#if defined(_WIN32)
    (void)size;
    *kind = GetFileType((HANDLE)(uintptr_t)file);
#else
    struct stat metadata;
    if (fstat((int)file, &metadata) < 0) return -errno;
    *kind = metadata.st_mode;
    *size = metadata.st_size;
#endif
    return 0;
}

int32_t knix_portable_disk_size(uint64_t file, int64_t *size) {
#if defined(_WIN32)
    LARGE_INTEGER length;
    if (!GetFileSizeEx((HANDLE)(uintptr_t)file, &length)) return -EIO;
    *size = length.QuadPart;
    return 0;
#else
    (void)file; (void)size;
    return -ENOSYS;
#endif
}

int64_t knix_portable_read(uint64_t file, struct knix_bytes bytes, int64_t offset) {
#if defined(_WIN32)
    HANDLE handle = (HANDLE)(uintptr_t)file;
    LARGE_INTEGER position;
    position.QuadPart = offset;
    if (bytes.len < 0 || bytes.len > UINT32_MAX) return -EINVAL;
    if (!SetFilePointerEx(handle, position, NULL, FILE_BEGIN)) return -EIO;
    DWORD count = 0;
    if (!ReadFile(handle, bytes.data, (DWORD)bytes.len, &count, NULL)) return -EIO;
    return count;
#else
    ssize_t count = pread((int)file, bytes.data, (size_t)bytes.len, (off_t)offset);
    return count < 0 ? -errno : count;
#endif
}

void knix_portable_close(uint64_t file) {
#if defined(_WIN32)
    CloseHandle((HANDLE)(uintptr_t)file);
#else
    close((int)file);
#endif
}
#endif

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__)) && !defined(KNIX_QEMU_TEST_TRANSPORT)
#include <elf.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <sys/ptrace.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <linux/ptrace.h>

#if defined(__x86_64__)
#include <sys/user.h>
_Static_assert(PTRACE_GETREGS == 12 && PTRACE_SETREGS == 13 && PTRACE_SYSEMU == 31,
               "K x86-64 ptrace requests");
_Static_assert(SYS_ptrace == 101 && SYS_wait4 == 61 && SYS_kill == 62 && SYS_tgkill == 234 &&
               SYS_process_vm_readv == 310 && SYS_process_vm_writev == 311, "K x86-64 trace syscall numbers");
_Static_assert(SYS_readlinkat == 267 && SYS_setpgid == 109 && SYS_fcntl == 72 && SYS_dup3 == 292 && SYS_close == 3 &&
               SYS_rt_sigaction == 13 && SYS_rt_sigprocmask == 14 && SYS_execve == 59, "K x86-64 child syscall numbers");
_Static_assert(SYS_pipe2 == 293 && SYS_ppoll == 271 && SYS_sendto == 44 && SYS_splice == 275,
               "K x86-64 output syscall numbers");
_Static_assert(SYS_nanosleep == 35 && SYS_rt_sigtimedwait == 128, "K x86-64 wait syscall numbers");
_Static_assert(SYS_clock_gettime == 228, "K x86-64 time syscall number");
typedef struct user_regs_struct guest_registers;
#else
#include <asm/ptrace.h>
_Static_assert(SYS_ptrace == 117 && SYS_wait4 == 260 && SYS_kill == 129 && SYS_tgkill == 131 &&
               SYS_process_vm_readv == 270 && SYS_process_vm_writev == 271, "K AArch64 trace syscall numbers");
_Static_assert(SYS_readlinkat == 78 && SYS_setpgid == 154 && SYS_fcntl == 25 && SYS_dup3 == 24 && SYS_close == 57 &&
               SYS_rt_sigaction == 134 && SYS_rt_sigprocmask == 135 && SYS_execve == 221, "K AArch64 child syscall numbers");
_Static_assert(SYS_pipe2 == 59 && SYS_ppoll == 73 && SYS_sendto == 206 && SYS_splice == 76,
               "K AArch64 output syscall numbers");
_Static_assert(SYS_nanosleep == 101 && SYS_rt_sigtimedwait == 137, "K AArch64 wait syscall numbers");
_Static_assert(SYS_clock_gettime == 113, "K AArch64 time syscall number");
typedef struct user_pt_regs guest_registers;
#endif

_Static_assert((PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXIT) == 0x00100049,
               "K ptrace options");
_Static_assert(PTRACE_CONT == 7 && PTRACE_SYSCALL == 24 && PTRACE_SETOPTIONS == 0x4200 &&
               PTRACE_GETEVENTMSG == 0x4201 && PTRACE_GETSIGINFO == 0x4202 && PTRACE_SETSIGINFO == 0x4203 &&
               PTRACE_GETREGSET == 0x4204 && PTRACE_SETREGSET == 0x4205 && PTRACE_PEEKSIGINFO == 0x4209 &&
               PTRACE_GETSIGMASK == 0x420a && PTRACE_SETSIGMASK == 0x420b && PTRACE_GET_SYSCALL_INFO == 0x420e,
               "K ptrace requests");
_Static_assert(sizeof(unsigned long) == 8 && NT_PRSTATUS == 1 && NT_ARM_TLS == 0x401 && NT_ARM_SYSTEM_CALL == 0x404,
               "K ptrace event word and register set types");
_Static_assert(sizeof(struct iovec) == 16 && offsetof(struct iovec, iov_base) == 0 &&
               offsetof(struct iovec, iov_len) == 8, "K Linux iovec layout");
_Static_assert(__WALL == 0x40000000 && WNOHANG == 1, "K wait4 options");
_Static_assert(SIGCHLD == 17 && SIG_BLOCK == 0 && SIG_UNBLOCK == 1 && SA_NOCLDSTOP == 1 && SA_NOCLDWAIT == 2,
               "K child notification constants");
_Static_assert(SYS_close_range == 436 && AT_FDCWD == -100 && F_SETFD == 2 && SIG_SETMASK == 2 && RLIMIT_CORE == 4 &&
               PR_SET_NO_NEW_PRIVS == 38, "K child startup constants");
_Static_assert(O_NONBLOCK == 0x800 && O_CLOEXEC == 0x80000 && POLLOUT == 4 && MSG_DONTWAIT == 0x40 &&
               MSG_NOSIGNAL == 0x4000 && SPLICE_F_NONBLOCK == 2 && SIGPIPE == 13, "K output syscall constants");
_Static_assert(sizeof(struct pollfd) == 8 && offsetof(struct pollfd, events) == 4 &&
               offsetof(struct pollfd, revents) == 6, "K pollfd layout");
_Static_assert(CLOCK_MONOTONIC == 1 && sizeof(struct timespec) == 16 && offsetof(struct timespec, tv_nsec) == 8,
               "K monotonic clock ABI");

// Register array indices used by the K Linux syscall transport.
enum { TRACE_REGISTER_WORDS = 34 };
#define VERIFY_REGISTER(field, word) \
    _Static_assert(offsetof(guest_registers, field) == (word) * sizeof(uint64_t), #field " register word")
#if defined(__x86_64__)
_Static_assert(sizeof(guest_registers) == 27 * sizeof(uint64_t), "x86-64 register size");
VERIFY_REGISTER(r15, 0);
VERIFY_REGISTER(rdi, 14);
VERIFY_REGISTER(rsi, 13);
VERIFY_REGISTER(rdx, 12);
VERIFY_REGISTER(r10, 7);
VERIFY_REGISTER(r8, 9);
VERIFY_REGISTER(r9, 8);
VERIFY_REGISTER(rax, 10);
VERIFY_REGISTER(orig_rax, 15);
VERIFY_REGISTER(rip, 16);
VERIFY_REGISTER(eflags, 18);
VERIFY_REGISTER(rsp, 19);
VERIFY_REGISTER(fs_base, 21);
VERIFY_REGISTER(gs_base, 22);
#else
_Static_assert(sizeof(guest_registers) == TRACE_REGISTER_WORDS * sizeof(uint64_t), "AArch64 register size");
VERIFY_REGISTER(regs, 0);
VERIFY_REGISTER(sp, 31);
VERIFY_REGISTER(pc, 32);
#endif
#undef VERIFY_REGISTER

#if !defined(KNIX_LINUX_NATIVE_BUILD)
int32_t knix_linux_machine(void);

int32_t knix_native_machine(void) {
    return sysconf(_SC_PAGESIZE) == 4096 ? knix_linux_machine() : 0;
}

int32_t knix_linux_worker_fork(void) {
    pid_t pid = fork();
    return pid < 0 ? -errno : pid;
}
#endif

_Static_assert(sizeof(pid_t) == 4 && sizeof(errno) == 4 && ENOSYS == 38, "K Linux process creation ABI");

// The K signal adapter reads and updates only the verified siginfo_t fields.
_Static_assert(sizeof(siginfo_t) == 128 && offsetof(siginfo_t, si_signo) == 0 &&
               offsetof(siginfo_t, si_errno) == 4 && offsetof(siginfo_t, si_code) == 8 &&
               offsetof(siginfo_t, si_pid) == 16 && offsetof(siginfo_t, si_uid) == 20 &&
               offsetof(siginfo_t, si_value) == 24, "K signal information layout");
_Static_assert(SI_USER == 0 && SI_QUEUE == -1 && SI_TKILL == -6 && SIGSTOP == 19 && SIGKILL == 9,
               "Linux signal constants used by K");
_Static_assert(SIGTRAP == 5 && SI_KERNEL == 128 && TRAP_BRKPT == 1, "K bootstrap trap codes");
_Static_assert(sizeof(struct ptrace_peeksiginfo_args) == 16 &&
               offsetof(struct ptrace_peeksiginfo_args, off) == 0 &&
               offsetof(struct ptrace_peeksiginfo_args, flags) == 8 &&
               offsetof(struct ptrace_peeksiginfo_args, nr) == 12 && PTRACE_PEEKSIGINFO_SHARED == 1,
               "K pending signal request layout");

enum { SYSCALL_RECORD_BYTES = 80 };
_Static_assert(offsetof(struct ptrace_syscall_info, op) == 0 &&
               offsetof(struct ptrace_syscall_info, arch) == 4 &&
               offsetof(struct ptrace_syscall_info, instruction_pointer) == 8 &&
               offsetof(struct ptrace_syscall_info, stack_pointer) == 16 &&
               offsetof(struct ptrace_syscall_info, entry.nr) == 24 &&
               offsetof(struct ptrace_syscall_info, entry.args) == 32 &&
               sizeof(((struct ptrace_syscall_info *)0)->entry.args) == SYSCALL_RECORD_BYTES - 32 &&
               offsetof(struct ptrace_syscall_info, exit.rval) == 24 &&
               sizeof(((struct ptrace_syscall_info *)0)->exit.rval) == 8 &&
               PTRACE_SYSCALL_INFO_ENTRY == 1 && PTRACE_SYSCALL_INFO_EXIT == 2,
               "K syscall information layout");

#else
#if !defined(KNIX_QEMU_TEST_TRANSPORT)
int32_t knix_native_machine(void) { return 0; }
#endif

int32_t knix_linux_worker_fork(void) { return -ENOSYS; }
#endif

#if !defined(KNIX_QEMU_TEST_TRANSPORT) && !defined(KNIX_LINUX_NATIVE_BUILD)
int32_t knix_native_next(int32_t group, int32_t pid, int64_t deadline, struct knix_words frame,
                         int32_t delivery, int32_t quantum_ms) {
    (void)group; (void)pid; (void)deadline; (void)frame; (void)delivery; (void)quantum_ms;
    return -ENOSYS;
}

int64_t knix_native_stream(int32_t fd, struct knix_bytes data, int64_t deadline) {
    (void)fd; (void)data; (void)deadline;
    return -ENOSYS;
}

void knix_native_stop(int32_t pid) { (void)pid; }

int32_t knix_native_reply(int32_t pid, int64_t value) {
    (void)pid; (void)value;
    return -ENOSYS;
}

int32_t knix_native_set_fs(int32_t pid, uint64_t address) {
    (void)pid; (void)address;
    return -ENOSYS;
}
#endif
