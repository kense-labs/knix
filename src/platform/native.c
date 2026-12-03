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
    char terminated[4096];
    if (path.len <= 0 || path.len >= (int64_t)sizeof(terminated) ||
        memchr(path.data, 0, (size_t)path.len)) {
        return -EINVAL;
    }
    memcpy(terminated, path.data, (size_t)path.len);
    terminated[path.len] = 0;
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

int64_t knix_image_read(int32_t fd, struct knix_bytes bytes) {
    size_t consumed = 0;
#if defined(_WIN32)
    if (bytes.len < 0 || bytes.len > INT_MAX) return -EINVAL;
    if (_lseeki64(fd, 0, SEEK_SET) < 0) return -errno;
#endif
    while (consumed < (size_t)bytes.len) {
#if defined(_WIN32)
        int n = _read(fd, bytes.data + consumed, (unsigned int)((size_t)bytes.len - consumed));
#else
        ssize_t n = pread(fd, bytes.data + consumed, (size_t)bytes.len - consumed,
                          (off_t)consumed);
#endif
        if (n == 0) break;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        consumed += (size_t)n;
    }
    return (int64_t)consumed;
}

void knix_image_close(int32_t fd) {
#if defined(_WIN32)
    (void)_close(fd);
#else
    (void)close(fd);
#endif
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__)) && !defined(KNIX_PARTITION_TRANSPORT)
#define KNIX_LINUX_TRACER 1
#include "startup.h"

#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <sys/mman.h>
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

static int wait_before(pid_t pid, int *status, int64_t deadline) {
    sigset_t notifications, previous;
    struct sigaction disposition;
    // Block before checking waitpid so a stop between the check and the wait
    // leaves a pending notification. Preserve inherited SIGCHLD handling.
    const int blocked_here = sigaction(SIGCHLD, NULL, &disposition) == 0 &&
        disposition.sa_handler == SIG_DFL && !(disposition.sa_flags & (SA_NOCLDSTOP | SA_NOCLDWAIT)) &&
        sigemptyset(&notifications) == 0 && sigaddset(&notifications, SIGCHLD) == 0 &&
        sigprocmask(SIG_BLOCK, &notifications, &previous) == 0 && sigismember(&previous, SIGCHLD) == 0;
    int use_notifications = blocked_here;
    int result;
    const struct timespec pause = {0, 1000000};
    for (;;) {
        pid_t observed = waitpid(pid, status, WNOHANG | __WALL);
        if (observed == pid) {
            result = 0;
            break;
        }
        if (observed < 0 && errno != EINTR) {
            result = -errno;
            break;
        }
        int64_t now = knix_monotonic_ms();
        if (now < 0 || now >= deadline) {
            result = now < 0 ? (int)now : -ETIMEDOUT;
            break;
        }
        if (use_notifications) {
            // Recheck periodically if Linux delivers SIGCHLD to another host thread.
            if (sigtimedwait(&notifications, NULL, &pause) < 0 && errno != EAGAIN && errno != EINTR)
                use_notifications = 0;
        } else {
            (void)nanosleep(&pause, NULL);
        }
    }
    if (blocked_here && sigprocmask(SIG_UNBLOCK, &notifications, NULL) < 0 && result == 0)
        result = -errno;
    return result;
}

void knix_native_stop(int32_t pid) {
    int status;
    pid_t observed;
    do { observed = waitpid(pid, &status, WNOHANG | __WALL); } while (observed < 0 && errno == EINTR);
    if (observed == 0 || (observed == pid && WIFSTOPPED(status))) {
        (void)kill(pid, SIGKILL);
        if (observed == pid) (void)ptrace(PTRACE_CONT, pid, 0, 0);
    }
    for (;;) {
        observed = waitpid(-pid, &status, __WALL);
        if (observed < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (WIFSTOPPED(status)) (void)ptrace(PTRACE_CONT, observed, 0, 0);
    }
    while ((observed = waitpid(pid, &status, __WALL)) > 0 || errno == EINTR) {
        if (observed == pid && WIFSTOPPED(status)) (void)ptrace(PTRACE_CONT, pid, 0, 0);
    }
}

static int get_helper(char *path, size_t size) {
    ssize_t length = readlink("/proc/self/exe", path, size - 1);
    if (length < 0) return -errno;
    if ((size_t)length >= size - 1) return -ENAMETOOLONG;
    path[length] = 0;
    char *name = strrchr(path, '/');
    const char helper[] = "knix-bootstrap";
    if (!name || (size_t)(name + 1 - path) + sizeof(helper) > size) return -ENAMETOOLONG;
    memcpy(name + 1, helper, sizeof(helper));
    return 0;
}

static pid_t launch_helper(const char *helper, int fd) {
    pid_t pid = fork();
    if (pid != 0) return pid;

    if (setpgid(0, 0) < 0) _exit(125);
    char *const argv[] = {(char *)helper, NULL};
    char *const env[] = {NULL};
    if (fd == 3) {
        if (fcntl(3, F_SETFD, 0) < 0) _exit(125);
    } else if (dup2(fd, 3) < 0) {
        _exit(125);
    }
    for (int i = 0; i < 3; ++i) (void)close(i);
    if (syscall(SYS_close_range, 4U, ~0U, 0U) < 0) _exit(125);
    sigset_t unblocked;
    if (sigemptyset(&unblocked) < 0 || sigprocmask(SIG_SETMASK, &unblocked, NULL) < 0) _exit(125);
    const struct sigaction defaults = {.sa_handler = SIG_DFL};
    for (int number = 1; number <= 64; ++number) {
        if (number == SIGKILL || number == SIGSTOP) continue;
        if (sigaction(number, &defaults, NULL) < 0 && errno != EINVAL) _exit(125);
    }
    const struct rlimit core_limit = {0, 0};
    if (setrlimit(RLIMIT_CORE, &core_limit) < 0) _exit(125);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) _exit(125);
    execve(helper, argv, env);
    _exit(125);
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

int32_t knix_linux_worker_spawn(const struct knix_startup *request, struct knix_bytes image,
                                struct knix_bytes stack, struct knix_bytes files) {
    char helper[PATH_MAX];
    int result = get_helper(helper, sizeof(helper));
    if (result < 0) return result;

    int input = memfd_create("knix-startup", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (input < 0) return -errno;
    result = knix_write_all(input, request, sizeof(*request));
    if (result == 0) result = knix_write_all(input, image.data, (size_t)image.len);
    if (result == 0) result = knix_write_all(input, stack.data, (size_t)stack.len);
    if (result == 0) result = knix_write_all(input, files.data, (size_t)files.len);
    if (result == 0 && fcntl(input, F_ADD_SEALS,
                              F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) < 0) {
        result = -errno;
    }
    pid_t pid = -1;
    if (result == 0) {
        pid = launch_helper(helper, input);
        if (pid < 0) result = -errno;
    }
    (void)close(input);
    return result < 0 ? result : pid;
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

int32_t knix_trace_wait(int32_t pid, int64_t deadline, int32_t *status) {
    return wait_before(pid, status, deadline);
}

int32_t knix_trace_interrupt(int32_t group, int32_t pid) {
    return syscall(SYS_tgkill, group, pid, SIGSTOP) < 0 ? -errno : 0;
}

static int quantum_stop(const siginfo_t *signal) {
    return signal->si_signo == SIGSTOP && signal->si_code == SI_TKILL && signal->si_pid == getpid();
}

int32_t knix_trace_is_interrupt(int32_t pid) {
    siginfo_t signal;
    return ptrace(PTRACE_GETSIGINFO, pid, 0, &signal) >= 0 && quantum_stop(&signal);
}

int32_t knix_trace_signal(int32_t pid) {
    siginfo_t signal;
    if (ptrace(PTRACE_GETSIGINFO, pid, 0, &signal) < 0) return -errno;
    if (quantum_stop(&signal)) return 1;
    if (signal.si_code == SI_USER || signal.si_code == SI_TKILL || signal.si_code == SI_QUEUE) {
        const int internal = signal.si_pid == getpid();
        signal.si_pid = internal ? 1 : 0;
        signal.si_uid = internal ? 1000 : 0;
        if (!internal && signal.si_code == SI_QUEUE) signal.si_value.sival_ptr = NULL;
        if (ptrace(PTRACE_SETSIGINFO, pid, 0, &signal) < 0) return -errno;
    }
    return 0;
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

int32_t knix_native_pending(int32_t thread, int32_t shared, uint64_t *out) {
    uint64_t mask = 0;
    int result = knix_native_get_mask(thread, &mask);
    if (result < 0) return result;
    struct ptrace_peeksiginfo_args request = {
        .off = 0,
        .flags = shared ? PTRACE_PEEKSIGINFO_SHARED : 0,
        .nr = 32,
    };
    siginfo_t signals[32];
    *out = 0;
    // Standard and realtime signals share the queue. Bound work per step.
    while (request.off < 256) {
        const long count = ptrace(PTRACE_PEEKSIGINFO, thread, &request, signals);
        if (count < 0) return -errno;
        for (long i = 0; i < count; ++i) {
            const int number = signals[i].si_signo;
            if (number >= 1 && number <= 64 && !quantum_stop(&signals[i])) {
                *out |= UINT64_C(1) << (number - 1);
            }
        }
        if (count < request.nr) break;
        request.off += (uint64_t)count;
    }
    *out &= ~mask;
    return 0;
}

int32_t knix_native_signal(int32_t pid, int32_t thread, int32_t number) {
    if (pid <= 0 || thread < 0 || number < 0 || number > 64) return -EINVAL;
    if (thread == 0) return kill(pid, number) < 0 ? -errno : 0;
    return syscall(SYS_tgkill, pid, thread, number) < 0 ? -errno : 0;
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

int64_t knix_native_stream(int32_t fd, struct knix_bytes data, int64_t deadline) {
    struct stat target;
    if (fstat(fd, &target) < 0) return -errno;

    int staging[2] = {-1, -1};
    size_t length = (size_t)data.len;
    if (S_ISFIFO(target.st_mode)) {
        if (pipe2(staging, O_NONBLOCK | O_CLOEXEC) < 0) return -errno;
        ssize_t queued = write(staging[1], data.data, length);
        int saved = errno;
        (void)close(staging[1]);
        if (queued < 0) {
            (void)close(staging[0]);
            return -saved;
        }
        length = (size_t)queued;
    }
    const struct sigaction ignore = {.sa_handler = SIG_IGN};
    struct sigaction previous;
    if (sigaction(SIGPIPE, &ignore, &previous) < 0) {
        int saved = errno;
        if (staging[0] >= 0) (void)close(staging[0]);
        return -saved;
    }

    ssize_t result;
    for (;;) {
        int64_t now = knix_monotonic_ms();
        if (now < 0 || now >= deadline) {
            result = now < 0 ? now : -ETIMEDOUT;
            break;
        }
        int64_t remaining = deadline - now;
        struct pollfd ready = {fd, POLLOUT, 0};
        int polled = poll(&ready, 1, remaining <= INT_MAX ? (int)remaining : INT_MAX);
        if (polled == 0 || (polled < 0 && errno == EINTR)) continue;
        if (polled < 0) {
            result = -errno;
            break;
        }
        if (staging[0] >= 0) {
            result = splice(staging[0], NULL, fd, NULL, length, SPLICE_F_NONBLOCK);
        } else if (S_ISSOCK(target.st_mode)) {
            result = send(fd, data.data, length, MSG_DONTWAIT | MSG_NOSIGNAL);
        } else {
            result = write(fd, data.data, length);
        }
        if (result < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (result < 0) result = -errno;
        break;
    }
    (void)sigaction(SIGPIPE, &previous, NULL);
    if (staging[0] >= 0) (void)close(staging[0]);
    return result;
}

#else
#if !defined(KNIX_PARTITION_TRANSPORT)
int32_t knix_native_machine(void) { return 0; }
int64_t knix_monotonic_ms(void) { return -ENOSYS; }
#endif

struct knix_startup;

int32_t knix_linux_worker_spawn(const struct knix_startup *request, struct knix_bytes image,
                                struct knix_bytes stack, struct knix_bytes files) {
    (void)request; (void)image; (void)stack; (void)files;
    return -ENOSYS;
}

#if !defined(KNIX_PARTITION_TRANSPORT)
void knix_native_stop(int32_t pid) { (void)pid; }
#endif

int32_t knix_native_get_mask(int32_t pid, uint64_t *mask) {
    (void)pid; (void)mask;
    return -ENOSYS;
}

int32_t knix_native_set_mask(int32_t pid, uint64_t mask) {
    (void)pid; (void)mask;
    return -ENOSYS;
}

int32_t knix_native_pending(int32_t thread, int32_t shared, uint64_t *out) {
    (void)thread; (void)shared; (void)out;
    return -ENOSYS;
}

int32_t knix_native_signal(int32_t pid, int32_t thread, int32_t number) {
    (void)pid; (void)thread; (void)number;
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

#if !defined(KNIX_PARTITION_TRANSPORT)
int64_t knix_native_stream(int32_t fd, struct knix_bytes data, int64_t deadline) {
    (void)fd; (void)data; (void)deadline;
    return -ENOSYS;
}
#endif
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

int32_t knix_trace_wait(int32_t pid, int64_t deadline, int32_t *status) {
    (void)pid; (void)deadline; (void)status;
    return -ENOSYS;
}

int32_t knix_trace_interrupt(int32_t group, int32_t pid) {
    (void)group; (void)pid;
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

int32_t knix_trace_is_interrupt(int32_t pid) {
    (void)pid;
    return 0;
}

int32_t knix_trace_signal(int32_t pid) {
    (void)pid;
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
int32_t knix_native_reply(int32_t pid, int64_t value) {
    (void)pid; (void)value;
    return -ENOSYS;
}

int32_t knix_native_set_fs(int32_t pid, uint64_t address) {
    (void)pid; (void)address;
    return -ENOSYS;
}
#endif
