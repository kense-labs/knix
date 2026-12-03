#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <io.h>
#include <stdio.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

#include "slices.h"

struct knix_signal_entries {
    void *data;
    int64_t len;
};

_Static_assert(sizeof(struct knix_signal_entries) == 16, "K signal slice layout");

#if !defined(KNIX_PARTITION_TRANSPORT)
int32_t knix_native_partition(void) { return 0; }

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

int32_t knix_image_open(struct knix_bytes path) {
    const char *terminated = (const char *)path.data;
#if defined(_WIN32)
    HANDLE file = CreateFileA(terminated, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ? -ENOENT : -EACCES;
    }
    if (GetFileType(file) != FILE_TYPE_DISK) {
        CloseHandle(file);
        return -EINVAL;
    }
    int fd = _open_osfhandle((intptr_t)file, _O_RDONLY | _O_BINARY | _O_NOINHERIT);
    if (fd < 0) {
        int error = errno;
        CloseHandle(file);
        return -error;
    }
#else
    int fd = open(terminated, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (fd < 0) return -errno;
#endif
    return fd;
}

int64_t knix_image_size(int32_t fd) {
#if defined(_WIN32)
    struct _stat64 stat;
    if (_fstat64(fd, &stat) < 0) return -errno;
    if ((stat.st_mode & _S_IFMT) != _S_IFREG) return -EINVAL;
#else
    struct stat stat;
    if (fstat(fd, &stat) < 0) return -errno;
    if (!S_ISREG(stat.st_mode)) return -EINVAL;
#endif
    return stat.st_size;
}

int64_t knix_image_read_at(int32_t fd, struct knix_bytes bytes, int64_t offset) {
#if defined(_WIN32)
    if (bytes.len < 0 || bytes.len > INT_MAX) return -EINVAL;
    if (_lseeki64(fd, offset, SEEK_SET) < 0) return -errno;
    int count = _read(fd, bytes.data, (unsigned int)bytes.len);
#else
    ssize_t count = pread(fd, bytes.data, (size_t)bytes.len, (off_t)offset);
#endif
    return count < 0 ? -errno : count;
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__)) && !defined(KNIX_PARTITION_TRANSPORT)
#define KNIX_LINUX_TRACER 1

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
#include <linux/audit.h>
#include <linux/ptrace.h>

#if defined(__x86_64__)
#include <sys/user.h>
#define KNIX_MACHINE 62
#define KNIX_AUDIT_ARCH AUDIT_ARCH_X86_64
#define KNIX_RESUME PTRACE_SYSEMU
typedef struct user_regs_struct guest_registers;
#else
#include <asm/ptrace.h>
#include <elf.h>
#define KNIX_MACHINE 183
#define KNIX_AUDIT_ARCH AUDIT_ARCH_AARCH64
#define KNIX_RESUME PTRACE_SYSCALL
typedef struct user_pt_regs guest_registers;
#endif

#define KNIX_PTRACE_OPTIONS (PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXIT)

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

int32_t knix_native_machine(void) {
    return sysconf(_SC_PAGESIZE) == 4096 ? KNIX_MACHINE : 0;
}

int64_t knix_monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) return -errno;
    return now.tv_sec * INT64_C(1000) + now.tv_nsec / 1000000;
}

static int sigchld_set(sigset_t *signals) {
    if (sigemptyset(signals) < 0 || sigaddset(signals, SIGCHLD) < 0) return -errno;
    return 0;
}

int32_t knix_trace_begin_wait(void) {
    struct sigaction disposition;
    sigset_t notifications, previous;
    return sigaction(SIGCHLD, NULL, &disposition) == 0 && disposition.sa_handler == SIG_DFL &&
           !(disposition.sa_flags & (SA_NOCLDSTOP | SA_NOCLDWAIT)) && sigchld_set(&notifications) == 0 &&
           sigprocmask(SIG_BLOCK, &notifications, &previous) == 0 && sigismember(&previous, SIGCHLD) == 0;
}

int32_t knix_trace_end_wait(void) {
    sigset_t notifications;
    int status = sigchld_set(&notifications);
    if (status < 0) return status;
    return sigprocmask(SIG_UNBLOCK, &notifications, NULL) < 0 ? -errno : 0;
}

int32_t knix_trace_observe(int32_t pid, int32_t blocking, int32_t *status) {
    pid_t observed = waitpid(pid, status, __WALL | (blocking ? 0 : WNOHANG));
    return observed < 0 ? -errno : observed;
}

int32_t knix_trace_pause(int32_t notifications, int64_t nanoseconds) {
    const struct timespec pause = {0, nanoseconds};
    if (!notifications) return nanosleep(&pause, NULL) < 0 ? -errno : 0;
    sigset_t signals;
    int status = sigchld_set(&signals);
    if (status < 0) return status;
    return sigtimedwait(&signals, NULL, &pause) < 0 ? -errno : 0;
}

int32_t knix_linux_worker_executable(struct knix_bytes path) {
    ssize_t length = readlink("/proc/self/exe", (char *)path.data, (size_t)path.len);
    return length < 0 ? -errno : (int32_t)length;
}

int32_t knix_linux_worker_fork(void) {
    pid_t pid = fork();
    return pid < 0 ? -errno : pid;
}

int32_t knix_linux_worker_set_group(void) {
    return setpgid(0, 0) < 0 ? -errno : 0;
}

int32_t knix_linux_worker_keep_input(int32_t fd) {
    return fcntl(fd, F_SETFD, 0) < 0 ? -errno : 0;
}

int32_t knix_linux_worker_dup_input(int32_t fd, int32_t target) {
    return dup2(fd, target) < 0 ? -errno : 0;
}

int32_t knix_linux_worker_close_from(int32_t first) {
    return syscall(SYS_close_range, (unsigned int)first, UINT_MAX, 0U) < 0 ? -errno : 0;
}

int32_t knix_linux_worker_unmask_signals(void) {
    sigset_t unblocked;
    if (sigemptyset(&unblocked) < 0) return -errno;
    return sigprocmask(SIG_SETMASK, &unblocked, NULL) < 0 ? -errno : 0;
}

int32_t knix_linux_worker_reset_signal(int32_t number) {
    const struct sigaction defaults = {.sa_handler = SIG_DFL};
    return sigaction(number, &defaults, NULL) < 0 ? -errno : 0;
}

int32_t knix_linux_worker_limit_cores(uint64_t limit) {
    const struct rlimit cores = {limit, limit};
    return setrlimit(RLIMIT_CORE, &cores) < 0 ? -errno : 0;
}

int32_t knix_linux_worker_lock_privileges(void) {
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ? -errno : 0;
}

void knix_linux_worker_exec(struct knix_bytes path) {
    char *const argv[] = {(char *)path.data, NULL};
    char *const env[] = {NULL};
    execve(argv[0], argv, env);
}

static int read_registers(pid_t pid, guest_registers *regs) {
#if defined(__x86_64__)
    return ptrace(PTRACE_GETREGS, pid, 0, regs) < 0 ? -errno : 0;
#else
    struct iovec layout = {regs, sizeof(*regs)};
    if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &layout) < 0) return -errno;
    return layout.iov_len == sizeof(*regs) ? 0 : -EPROTO;
#endif
}

static int write_registers(pid_t pid, guest_registers *regs) {
#if defined(__x86_64__)
    return ptrace(PTRACE_SETREGS, pid, 0, regs) < 0 ? -errno : 0;
#else
    struct iovec layout = {regs, sizeof(*regs)};
    return ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &layout) < 0 ? -errno : 0;
#endif
}

int32_t knix_trace_read_registers(int32_t pid, struct knix_words registers) {
    if (registers.len != TRACE_REGISTER_WORDS) return -EINVAL;
    guest_registers native;
    int status = read_registers(pid, &native);
    if (status == 0) memcpy(registers.data, &native, sizeof(native));
    return status;
}

int32_t knix_trace_write_registers(int32_t pid, struct knix_words registers) {
    if (registers.len != TRACE_REGISTER_WORDS) return -EINVAL;
    guest_registers native;
    memcpy(&native, registers.data, sizeof(native));
    return write_registers(pid, &native);
}

int32_t knix_trace_set_syscall_number(int32_t pid, int32_t number) {
#if defined(__aarch64__)
    struct iovec layout = {&number, sizeof(number)};
    return ptrace(PTRACE_SETREGSET, pid, NT_ARM_SYSTEM_CALL, &layout) < 0 ? -errno : 0;
#else
    (void)pid; (void)number;
    return -ENOSYS;
#endif
}

int32_t knix_trace_clear_tls(int32_t pid) {
#if defined(__aarch64__)
    uint64_t tls[2] = {0, 0};
    struct iovec format = {tls, sizeof(tls)};
    return ptrace(PTRACE_SETREGSET, pid, NT_ARM_TLS, &format) < 0 ? -errno : 0;
#else
    (void)pid;
    return -ENOSYS;
#endif
}

int32_t knix_trace_set_options(int32_t pid) {
    return ptrace(PTRACE_SETOPTIONS, pid, 0, KNIX_PTRACE_OPTIONS) < 0 ? -errno : 0;
}

int32_t knix_trace_event_message(int32_t pid, uint64_t *message) {
    unsigned long native;
    if (ptrace(PTRACE_GETEVENTMSG, pid, 0, &native) < 0) return -errno;
    *message = native;
    return 0;
}

int32_t knix_trace_continue(int32_t pid) {
    return ptrace(PTRACE_CONT, pid, 0, 0) < 0 ? -errno : 0;
}

int32_t knix_trace_resume(int32_t pid, int32_t delivery) {
    return ptrace(KNIX_RESUME, pid, 0, (uintptr_t)delivery) < 0 ? -errno : 0;
}

int32_t knix_trace_resume_syscall(int32_t pid) {
    return ptrace(PTRACE_SYSCALL, pid, 0, 0) < 0 ? -errno : 0;
}

// The K signal adapter reads and updates only the verified siginfo_t fields.
enum { SIGNAL_BATCH = 32 };
_Static_assert(sizeof(siginfo_t) == 128 && offsetof(siginfo_t, si_signo) == 0 &&
               offsetof(siginfo_t, si_errno) == 4 && offsetof(siginfo_t, si_code) == 8 &&
               offsetof(siginfo_t, si_pid) == 16 && offsetof(siginfo_t, si_uid) == 20 &&
               offsetof(siginfo_t, si_value) == 24, "K signal information layout");
_Static_assert(SI_USER == 0 && SI_QUEUE == -1 && SI_TKILL == -6 && SIGSTOP == 19 && SIGKILL == 9,
               "Linux signal constants used by K");

int32_t knix_trace_read_signal(int32_t pid, void *out) {
    siginfo_t info;
    if (ptrace(PTRACE_GETSIGINFO, pid, 0, &info) < 0) return -errno;
    memcpy(out, &info, sizeof(info));
    return 0;
}

int32_t knix_trace_write_signal(int32_t pid, const void *record) {
    siginfo_t info;
    memcpy(&info, record, sizeof(info));
    return ptrace(PTRACE_SETSIGINFO, pid, 0, &info) < 0 ? -errno : 0;
}

int32_t knix_trace_peek_signals(int32_t pid, int32_t shared, uint64_t offset, struct knix_signal_entries entries) {
    if (entries.len <= 0 || entries.len > SIGNAL_BATCH) return -EINVAL;
    const struct ptrace_peeksiginfo_args request = {
        .off = offset,
        .flags = shared ? PTRACE_PEEKSIGINFO_SHARED : 0,
        .nr = (int32_t)entries.len,
    };
    siginfo_t signals[SIGNAL_BATCH];
    long count = ptrace(PTRACE_PEEKSIGINFO, pid, &request, signals);
    if (count < 0) return -errno;
    if (count > entries.len) return -EPROTO;
    memcpy(entries.data, signals, (size_t)count * sizeof(signals[0]));
    return (int32_t)count;
}

int32_t knix_host_signal_process(int32_t pid, int32_t number) {
    return kill(pid, number) < 0 ? -errno : 0;
}

int32_t knix_host_signal_thread(int32_t group, int32_t thread, int32_t number) {
    return syscall(SYS_tgkill, group, thread, number) < 0 ? -errno : 0;
}

struct knix_syscall_info {
    uint64_t instruction;
    uint64_t number;
    uint64_t args[6];
    int64_t value;
};

_Static_assert(sizeof(struct knix_syscall_info) == 9 * sizeof(uint64_t), "K syscall information layout");

int32_t knix_trace_syscall_info(int32_t pid, struct knix_syscall_info *out) {
    struct ptrace_syscall_info info = {0};
    long received = ptrace(PTRACE_GET_SYSCALL_INFO, pid, sizeof(info), &info);
    if (received < 0) return -errno;
    if (info.arch != KNIX_AUDIT_ARCH) return 0;
    if (info.op == PTRACE_SYSCALL_INFO_ENTRY &&
        (size_t)received >= offsetof(struct ptrace_syscall_info, entry) + sizeof(info.entry)) {
        struct knix_syscall_info decoded = {.instruction = info.instruction_pointer, .number = info.entry.nr};
        memcpy(decoded.args, info.entry.args, sizeof(decoded.args));
        memcpy(out, &decoded, sizeof(decoded));
        return PTRACE_SYSCALL_INFO_ENTRY;
    }
    if (info.op == PTRACE_SYSCALL_INFO_EXIT &&
        (size_t)received >= offsetof(struct ptrace_syscall_info, exit.rval) + sizeof(info.exit.rval)) {
        struct knix_syscall_info decoded = {.value = info.exit.rval};
        memcpy(out, &decoded, sizeof(decoded));
        return PTRACE_SYSCALL_INFO_EXIT;
    }
    return 0;
}

int32_t knix_native_get_mask(int32_t pid, uint64_t *mask) {
    return ptrace(PTRACE_GETSIGMASK, pid, sizeof(*mask), mask) < 0 ? -errno : 0;
}

int32_t knix_native_set_mask(int32_t pid, uint64_t mask) {
    return ptrace(PTRACE_SETSIGMASK, pid, sizeof(mask), &mask) < 0 ? -errno : 0;
}

int64_t knix_native_read(int32_t pid, uint64_t address, struct knix_bytes out) {
    if (out.len == 0) return 0;
    struct iovec local = {out.data, (size_t)out.len};
    struct iovec remote = {(void *)(uintptr_t)address, (size_t)out.len};
    ssize_t count = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    return count < 0 ? -errno : count;
}

int64_t knix_native_write(int32_t pid, uint64_t address, struct knix_bytes data) {
    if (data.len == 0) return 0;
    struct iovec local = {data.data, (size_t)data.len};
    struct iovec remote = {(void *)(uintptr_t)address, (size_t)data.len};
    ssize_t count = process_vm_writev(pid, &local, 1, &remote, 1, 0);
    return count < 0 ? -errno : count;
}

// Descriptor kinds and SIGPIPE storage shared with the K stream relay.
enum { STREAM_PIPE = 1, STREAM_SOCKET = 2, SIGNAL_ACTION_BYTES = 256 };
_Static_assert(sizeof(struct sigaction) <= SIGNAL_ACTION_BYTES, "SIGPIPE snapshot size");

int32_t knix_stream_kind(int32_t fd) {
    struct stat target;
    if (fstat(fd, &target) < 0) return -errno;
    if (S_ISFIFO(target.st_mode)) return STREAM_PIPE;
    if (S_ISSOCK(target.st_mode)) return STREAM_SOCKET;
    return 0;
}

int32_t knix_stream_pipe(int32_t *read_end, int32_t *write_end) {
    int ends[2];
    if (pipe2(ends, O_NONBLOCK | O_CLOEXEC) < 0) return -errno;
    *read_end = ends[0];
    *write_end = ends[1];
    return 0;
}

int32_t knix_stream_ignore_sigpipe(struct knix_bytes snapshot) {
    const struct sigaction ignore = {.sa_handler = SIG_IGN};
    struct sigaction previous = {0};
    if (snapshot.len < (int64_t)sizeof(previous)) return -EINVAL;
    if (sigaction(SIGPIPE, &ignore, &previous) < 0) return -errno;
    memcpy(snapshot.data, &previous, sizeof(previous));
    return 0;
}

void knix_stream_restore_sigpipe(struct knix_bytes snapshot) {
    struct sigaction previous;
    if (snapshot.len < (int64_t)sizeof(previous)) return;
    memcpy(&previous, snapshot.data, sizeof(previous));
    (void)sigaction(SIGPIPE, &previous, NULL);
}

int32_t knix_stream_poll(int32_t fd, int32_t remaining_ms) {
    struct pollfd ready = {fd, POLLOUT, 0};
    int status = poll(&ready, 1, remaining_ms);
    return status < 0 ? -errno : status;
}

int64_t knix_stream_send(int32_t fd, struct knix_bytes data) {
    ssize_t count = send(fd, data.data, (size_t)data.len, MSG_DONTWAIT | MSG_NOSIGNAL);
    return count < 0 ? -errno : count;
}

int64_t knix_stream_splice(int32_t input, int32_t output, int64_t length) {
    ssize_t count = splice(input, NULL, output, NULL, (size_t)length, SPLICE_F_NONBLOCK);
    return count < 0 ? -errno : count;
}

#else
#if !defined(KNIX_PARTITION_TRANSPORT)
int32_t knix_native_machine(void) { return 0; }
int64_t knix_monotonic_ms(void) { return -ENOSYS; }
#endif

int32_t knix_linux_worker_executable(struct knix_bytes path) {
    (void)path;
    return -ENOSYS;
}

int32_t knix_linux_worker_fork(void) { return -ENOSYS; }
int32_t knix_linux_worker_set_group(void) { return -ENOSYS; }
int32_t knix_linux_worker_unmask_signals(void) { return -ENOSYS; }
int32_t knix_linux_worker_lock_privileges(void) { return -ENOSYS; }

int32_t knix_linux_worker_keep_input(int32_t fd) {
    (void)fd;
    return -ENOSYS;
}

int32_t knix_linux_worker_dup_input(int32_t fd, int32_t target) {
    (void)fd; (void)target;
    return -ENOSYS;
}

int32_t knix_linux_worker_close_from(int32_t first) {
    (void)first;
    return -ENOSYS;
}

int32_t knix_linux_worker_reset_signal(int32_t number) {
    (void)number;
    return -ENOSYS;
}

int32_t knix_linux_worker_limit_cores(uint64_t limit) {
    (void)limit;
    return -ENOSYS;
}

void knix_linux_worker_exec(struct knix_bytes path) { (void)path; }

int32_t knix_native_get_mask(int32_t pid, uint64_t *mask) {
    (void)pid; (void)mask;
    return -ENOSYS;
}

int32_t knix_native_set_mask(int32_t pid, uint64_t mask) {
    (void)pid; (void)mask;
    return -ENOSYS;
}

int64_t knix_native_read(int32_t pid, uint64_t address, struct knix_bytes out) {
    (void)pid; (void)address; (void)out;
    return -ENOSYS;
}

int64_t knix_native_write(int32_t pid, uint64_t address, struct knix_bytes data) {
    (void)pid; (void)address; (void)data;
    return -ENOSYS;
}

int32_t knix_stream_kind(int32_t fd) {
    (void)fd;
    return -ENOSYS;
}

int32_t knix_stream_pipe(int32_t *read_end, int32_t *write_end) {
    (void)read_end; (void)write_end;
    return -ENOSYS;
}

int32_t knix_stream_ignore_sigpipe(struct knix_bytes snapshot) {
    (void)snapshot;
    return -ENOSYS;
}

void knix_stream_restore_sigpipe(struct knix_bytes snapshot) { (void)snapshot; }

int32_t knix_stream_poll(int32_t fd, int32_t remaining_ms) {
    (void)fd; (void)remaining_ms;
    return -ENOSYS;
}

int64_t knix_stream_send(int32_t fd, struct knix_bytes data) {
    (void)fd; (void)data;
    return -ENOSYS;
}

int64_t knix_stream_splice(int32_t input, int32_t output, int64_t length) {
    (void)input; (void)output; (void)length;
    return -ENOSYS;
}
#endif

#if !defined(KNIX_PARTITION_TRANSPORT)
int32_t knix_native_next(int32_t group, int32_t pid, int64_t deadline, struct knix_words frame,
                         int32_t delivery, int32_t quantum_ms) {
    (void)group; (void)pid; (void)deadline; (void)frame; (void)delivery; (void)quantum_ms;
    return -ENOSYS;
}
#endif

#if !defined(KNIX_LINUX_TRACER)
int32_t knix_trace_resume(int32_t pid, int32_t delivery) {
    (void)pid; (void)delivery;
    return -ENOSYS;
}

int32_t knix_trace_observe(int32_t pid, int32_t blocking, int32_t *status) {
    (void)pid; (void)blocking; (void)status;
    return -ENOSYS;
}

int32_t knix_trace_begin_wait(void) { return 0; }
int32_t knix_trace_end_wait(void) { return -ENOSYS; }

int32_t knix_trace_pause(int32_t notifications, int64_t nanoseconds) {
    (void)notifications; (void)nanoseconds;
    return -ENOSYS;
}

int32_t knix_trace_event_message(int32_t pid, uint64_t *message) {
    (void)pid; (void)message;
    return -ENOSYS;
}

int32_t knix_trace_continue(int32_t pid) {
    (void)pid;
    return -ENOSYS;
}

int32_t knix_trace_resume_syscall(int32_t pid) {
    (void)pid;
    return -ENOSYS;
}

int32_t knix_trace_set_options(int32_t pid) {
    (void)pid;
    return -ENOSYS;
}

int32_t knix_trace_read_registers(int32_t pid, struct knix_words registers) {
    (void)pid; (void)registers;
    return -ENOSYS;
}

int32_t knix_trace_write_registers(int32_t pid, struct knix_words registers) {
    (void)pid; (void)registers;
    return -ENOSYS;
}

int32_t knix_trace_read_signal(int32_t pid, void *out) {
    (void)pid; (void)out;
    return -ENOSYS;
}

int32_t knix_trace_write_signal(int32_t pid, const void *info) {
    (void)pid; (void)info;
    return -ENOSYS;
}

int32_t knix_trace_peek_signals(int32_t pid, int32_t shared, uint64_t offset, struct knix_signal_entries entries) {
    (void)pid; (void)shared; (void)offset; (void)entries;
    return -ENOSYS;
}

int32_t knix_host_signal_process(int32_t pid, int32_t number) {
    (void)pid; (void)number;
    return -ENOSYS;
}

int32_t knix_host_signal_thread(int32_t group, int32_t thread, int32_t number) {
    (void)group; (void)thread; (void)number;
    return -ENOSYS;
}

struct knix_syscall_info;

int32_t knix_trace_syscall_info(int32_t pid, struct knix_syscall_info *out) {
    (void)pid; (void)out;
    return -ENOSYS;
}

int32_t knix_trace_set_syscall_number(int32_t pid, int32_t number) {
    (void)pid; (void)number;
    return -ENOSYS;
}

int32_t knix_trace_clear_tls(int32_t pid) {
    (void)pid;
    return -ENOSYS;
}

#endif

#if !defined(KNIX_PARTITION_TRANSPORT)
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
