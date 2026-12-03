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

#if defined(__aarch64__)
static int set_syscall_number(pid_t pid, int number) {
    struct iovec layout = {&number, sizeof(number)};
    return ptrace(PTRACE_SETREGSET, pid, NT_ARM_SYSTEM_CALL, &layout) < 0 ? -errno : 0;
}
#endif

static int initialize_guest_registers(pid_t pid, uint64_t entry, uint64_t stack) {
#if defined(__x86_64__)
    guest_registers regs;
    int status = read_registers(pid, &regs);
    if (status < 0) return status;
    regs.rip = entry;
    regs.rsp = stack;
    regs.rax = regs.rbx = regs.rcx = regs.rdx = 0;
    regs.rsi = regs.rdi = regs.rbp = 0;
    regs.r8 = regs.r9 = regs.r10 = regs.r11 = regs.r12 = regs.r13 = regs.r14 = regs.r15 = 0;
    regs.fs_base = regs.gs_base = 0;
    regs.orig_rax = (uint64_t)-1;
    regs.eflags = 0x202;
    return write_registers(pid, &regs);
#else
    guest_registers regs = {.sp = stack, .pc = entry};
    int status = write_registers(pid, &regs);
    if (status < 0) return status;
    uint64_t tls[2] = {0, 0};
    struct iovec format = {tls, sizeof(tls)};
    return ptrace(PTRACE_SETREGSET, pid, NT_ARM_TLS, &format) < 0 ? -errno : 0;
#endif
}

int64_t knix_native_start(struct knix_bytes image, struct knix_words plan,
                         struct knix_bytes stack, struct knix_bytes files,
                         struct knix_words file_layout, int64_t deadline) {
    if (plan.len < 9 || plan.len > 4 + 5 * KNIX_MAX_SEGMENTS || (plan.len - 4) % 5 ||
        image.len <= 0 || image.len > KNIX_MAX_IMAGE || stack.len <= 0 ||
        files.len < 0 || files.len > KNIX_MAX_FILE_BYTES || file_layout.len < 0 ||
        file_layout.len > 2 * KNIX_MAX_FILES || file_layout.len % 2) {
        return -EINVAL;
    }
    char helper[PATH_MAX];
    int result = get_helper(helper, sizeof(helper));
    if (result < 0) return result;

    struct knix_startup request = {
        .parent = (uint64_t)getpid(),
        .stack_base = plan.data[1],
        .stack_size = plan.data[2],
        .stack_pointer = plan.data[3],
        .stack_bytes = (uint64_t)stack.len,
        .image_bytes = (uint64_t)image.len,
        .count = (uint64_t)(plan.len - 4) / 5,
        .file_bytes = (uint64_t)files.len,
        .file_count = (uint64_t)file_layout.len / 2,
    };
    memcpy(request.mappings, plan.data + 4, request.count * sizeof(request.mappings[0]));
    if (request.file_count) {
        memcpy(request.files, file_layout.data, request.file_count * sizeof(request.files[0]));
    }

    int input = memfd_create("knix-startup", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (input < 0) return -errno;
    result = knix_write_all(input, &request, sizeof(request));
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
    if (result < 0) return result;

    int status;
    result = wait_before(pid, &status, deadline);
    if (result == 0 && (WIFEXITED(status) || WIFSIGNALED(status))) return -ENOEXEC;
    if (result == 0 && (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP)) result = -ENOEXEC;
    if (result == 0 && ptrace(PTRACE_SETOPTIONS, pid, 0, KNIX_PTRACE_OPTIONS) < 0) result = -errno;

    if (result == 0) result = initialize_guest_registers(pid, plan.data[0], request.stack_pointer);
    if (result < 0) {
        knix_native_stop(pid);
        return result;
    }
    return pid;
}

static int finish_exit_stop(pid_t pid, unsigned long *status) {
    if (ptrace(PTRACE_GETEVENTMSG, pid, 0, status) < 0) return -errno;
    return ptrace(PTRACE_CONT, pid, 0, 0) < 0 ? -errno : 0;
}

static int record_exit(int status, struct knix_words frame) {
    if (!WIFEXITED(status) && !WIFSIGNALED(status)) return -EPROTO;
    frame.data[0] = WIFEXITED(status) ? (uint64_t)WEXITSTATUS(status)
                                      : 128U + (uint64_t)WTERMSIG(status);
    frame.data[1] = WIFSIGNALED(status);
    return 2;
}

static int quantum_stop(const siginfo_t *signal) {
    return signal->si_signo == SIGSTOP && signal->si_code == SI_TKILL && signal->si_pid == getpid();
}

int32_t knix_native_next(int32_t group, int32_t pid, int64_t deadline, struct knix_words frame,
                         int32_t delivery, int32_t quantum_ms) {
    if (group <= 0 || pid <= 0 || frame.len != 7 || delivery < 0 || delivery > 64 ||
        quantum_ms < 0) return -EINVAL;
    int64_t now = knix_monotonic_ms();
    if (now < 0) return (int32_t)now;
    if (now >= deadline) return -ETIMEDOUT;
    if (ptrace(KNIX_RESUME, pid, 0, (uintptr_t)delivery) < 0) return -errno;

    int status;
    int64_t stop_at = deadline;
    if (quantum_ms > 0 && quantum_ms < deadline - now) stop_at = now + quantum_ms;
    int result = wait_before(pid, &status, stop_at);
    if (result == -ETIMEDOUT && stop_at < deadline) {
        // Suppress this tracer-generated signal at its delivery stop. It
        // provides a scheduling point even for code that never calls Linux.
        if (syscall(SYS_tgkill, group, pid, SIGSTOP) < 0 && errno != ESRCH) return -errno;
        result = wait_before(pid, &status, deadline);
    }
    if (result < 0) return result;
    if (WIFEXITED(status) || WIFSIGNALED(status)) return record_exit(status, frame);
    if (WIFSTOPPED(status) && (unsigned int)status >> 16 == PTRACE_EVENT_EXIT) {
        unsigned long exit_status;
        result = finish_exit_stop(pid, &exit_status);
        return result < 0 ? result : record_exit((int)exit_status, frame);
    }
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != (SIGTRAP | 0x80)) {
        frame.data[0] = WIFSTOPPED(status) ? 128U + (uint64_t)WSTOPSIG(status) : 125U;
        if (!WIFSTOPPED(status) || (unsigned int)status >> 16) return 3;
        siginfo_t signal;
        if (ptrace(PTRACE_GETSIGINFO, pid, 0, &signal) < 0) {
            return errno == EINVAL ? 3 : -errno;
        }
        if (quantum_stop(&signal)) return 5;
        if (signal.si_code == SI_USER || signal.si_code == SI_TKILL || signal.si_code == SI_QUEUE) {
            const int internal = signal.si_pid == getpid();
            signal.si_pid = internal ? 1 : 0;
            signal.si_uid = internal ? 1000 : 0;
            if (!internal && signal.si_code == SI_QUEUE) signal.si_value.sival_ptr = NULL;
            if (ptrace(PTRACE_SETSIGINFO, pid, 0, &signal) < 0) return -errno;
        }
        frame.data[0] = (uint64_t)WSTOPSIG(status);
        return 4;
    }

    struct ptrace_syscall_info info = {0};
    long received = ptrace(PTRACE_GET_SYSCALL_INFO, pid, sizeof(info), &info);
    if (received < 0) return -errno;
    if ((size_t)received < offsetof(struct ptrace_syscall_info, entry) + sizeof(info.entry) ||
        info.op != PTRACE_SYSCALL_INFO_ENTRY || info.arch != KNIX_AUDIT_ARCH) {
        frame.data[0] = 128U + SIGSYS;
        return 3;
    }
    frame.data[0] = info.entry.nr;
    memcpy(frame.data + 1, info.entry.args, sizeof(info.entry.args));
#if defined(__aarch64__)
    // The AArch64 tracer suppresses the call by changing the kernel syscall
    // register at entry. The guest stays stopped through the matching exit.
    result = set_syscall_number(pid, -1);
    if (result < 0) return result;
    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) < 0) return -errno;
    result = wait_before(pid, &status, deadline);
    if (result < 0) return result;
    if (WIFEXITED(status) || WIFSIGNALED(status)) return record_exit(status, frame);
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != (SIGTRAP | 0x80)) return -EPROTO;
    memset(&info, 0, sizeof(info));
    if (ptrace(PTRACE_GET_SYSCALL_INFO, pid, sizeof(info), &info) < 0) return -errno;
    if (info.op != PTRACE_SYSCALL_INFO_EXIT || info.arch != KNIX_AUDIT_ARCH) return -EPROTO;
#endif
    return 1;
}

int32_t knix_native_reply(int32_t pid, int64_t value) {
    guest_registers regs;
    int status = read_registers(pid, &regs);
    if (status < 0) return status;
#if defined(__x86_64__)
    regs.rax = (uint64_t)value;
#else
    // Linux handles ERESTARTSYS while returning through a signal frame.
    // Restore the syscall identity at exit after the skipped kernel call.
    if (value == -512) {
        if ((uint32_t)regs.regs[8] != SYS_futex) return -EPROTO;
        status = set_syscall_number(pid, SYS_futex);
        if (status < 0) return status;
    }
    regs.regs[0] = (uint64_t)value;
#endif
    return write_registers(pid, &regs);
}

#if defined(__x86_64__)
int32_t knix_native_set_fs(int32_t pid, uint64_t address) {
    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, pid, 0, &regs) < 0) return -errno;
    regs.fs_base = address;
    return ptrace(PTRACE_SETREGS, pid, 0, &regs) < 0 ? -errno : 0;
}
#endif

static int advance_syscall(pid_t pid, int64_t deadline, int *status) {
    for (;;) {
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) < 0) return -errno;
        const int result = wait_before(pid, status, deadline);
        if (result < 0) return result;
        if (!WIFSTOPPED(*status) || WSTOPSIG(*status) != SIGSTOP ||
            (unsigned int)*status >> 16) return 0;
        siginfo_t signal;
        if (ptrace(PTRACE_GETSIGINFO, pid, 0, &signal) < 0 || !quantum_stop(&signal)) return 0;
    }
}

static int syscall_stop(pid_t pid, int64_t deadline, struct ptrace_syscall_info *info) {
    int status;
    int result = advance_syscall(pid, deadline, &status);
    if (result < 0) return result;
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != (SIGTRAP | 0x80)) return -EPROTO;
    memset(info, 0, sizeof(*info));
    if (ptrace(PTRACE_GET_SYSCALL_INFO, pid, sizeof(*info), info) < 0) return -errno;
    return info->arch == KNIX_AUDIT_ARCH ? 0 : -EPROTO;
}

static int enter_worker_syscall(pid_t pid, uint64_t number, const uint64_t args[6],
                                int64_t deadline, guest_registers *stopped) {
    int result = read_registers(pid, stopped);
    if (result < 0) return result;
#if defined(__x86_64__)
    const uint64_t next_instruction = stopped->rip;
    const uint8_t syscall_instruction[] = {0x0f, 0x05};
#else
    const uint64_t next_instruction = stopped->pc;
    const uint8_t syscall_instruction[] = {0x01, 0x00, 0x00, 0xd4};
    if (next_instruction % sizeof(syscall_instruction)) return -EPROTO;
#endif
    if (next_instruction < sizeof(syscall_instruction)) return -EPROTO;
    uint8_t instruction[sizeof(syscall_instruction)];
    const uint64_t address = next_instruction - sizeof(instruction);
    const struct iovec local = {instruction, sizeof(instruction)};
    const struct iovec remote = {(void *)(uintptr_t)address, sizeof(instruction)};
    if (process_vm_readv(pid, &local, 1, &remote, 1, 0) != (ssize_t)sizeof(instruction) ||
        memcmp(instruction, syscall_instruction, sizeof(instruction))) return -EPROTO;

    // Re-enter the verified instruction with the arguments of the approved operation.
    guest_registers kernel = *stopped;
#if defined(__x86_64__)
    kernel.rip = address;
    kernel.rax = number;
    kernel.orig_rax = (uint64_t)-1;
    kernel.rdi = args[0];
    kernel.rsi = args[1];
    kernel.rdx = args[2];
    kernel.r10 = args[3];
    kernel.r8 = args[4];
    kernel.r9 = args[5];
#else
    kernel.pc = address;
    kernel.regs[8] = number;
    memcpy(kernel.regs, args, 6 * sizeof(args[0]));
#endif
    result = write_registers(pid, &kernel);
    if (result < 0) return result;

    struct ptrace_syscall_info info;
    result = syscall_stop(pid, deadline, &info);
    if (result == 0 && info.op == PTRACE_SYSCALL_INFO_EXIT) {
        result = syscall_stop(pid, deadline, &info);
    }
    if (result < 0) return result;
    if (info.op != PTRACE_SYSCALL_INFO_ENTRY || info.instruction_pointer != next_instruction ||
        info.entry.nr != number || memcmp(info.entry.args, args, sizeof(info.entry.args))) return -EPROTO;
    return 0;
}

static int run_worker_syscall(pid_t pid, uint64_t number, const uint64_t args[6],
                              int64_t deadline, int64_t *out) {
    guest_registers stopped;
    int result = enter_worker_syscall(pid, number, args, deadline, &stopped);
    if (result < 0) return result;
    struct ptrace_syscall_info info;
    result = syscall_stop(pid, deadline, &info);
    if (result < 0) return result;
    if (info.op != PTRACE_SYSCALL_INFO_EXIT) return -EPROTO;
    *out = info.exit.rval;
    // Signal return restores the interrupted context through the kernel.
    if (number == SYS_rt_sigreturn) return 0;
    return write_registers(pid, &stopped);
}

int32_t knix_native_clone(int32_t thread, uint64_t flags, uint64_t stack, uint64_t tls,
                         int64_t deadline, int64_t *out) {
    if (flags != KNIX_THREAD_FLAGS && flags != (KNIX_THREAD_FLAGS | CLONE_SETTLS)) return -EINVAL;
#if defined(__x86_64__)
    const uint64_t args[6] = {flags, stack, 0, 0, tls, 0};
#else
    const uint64_t args[6] = {flags, stack, 0, tls, 0, 0};
#endif
    guest_registers stopped;
    int result = enter_worker_syscall(thread, SYS_clone, args, deadline, &stopped);
    if (result < 0) return result;
    int status;
    if ((result = advance_syscall(thread, deadline, &status)) < 0) return result;

    unsigned long child = 0;
    struct ptrace_syscall_info info = {0};
    if (WIFSTOPPED(status) && (unsigned int)status >> 16 == PTRACE_EVENT_CLONE) {
        if (ptrace(PTRACE_GETEVENTMSG, thread, 0, &child) < 0) return -errno;
        if (child == 0 || child > INT_MAX) return -EPROTO;
        if ((result = wait_before((pid_t)child, &status, deadline)) < 0) return result;
        if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP) return -EPROTO;
        if (ptrace(PTRACE_SETOPTIONS, (pid_t)child, 0, KNIX_PTRACE_OPTIONS) < 0) return -errno;
        guest_registers registers;
        if ((result = read_registers((pid_t)child, &registers)) < 0) return result;
#if defined(__x86_64__)
        if (registers.rip != stopped.rip || registers.rsp != stack || registers.rax != 0) return -EPROTO;
        // The child inherits the guest arguments rather than the broker's
        // temporary argument registers. Its stack and TLS stay kernel-created.
        registers.rdi = stopped.rdi;
        registers.rsi = stopped.rsi;
        registers.rdx = stopped.rdx;
        registers.r10 = stopped.r10;
        registers.r8 = stopped.r8;
        registers.r9 = stopped.r9;
#else
        if (registers.pc != stopped.pc || registers.sp != stack || registers.regs[0] != 0) return -EPROTO;
        memcpy(registers.regs + 1, stopped.regs + 1, 5 * sizeof(registers.regs[0]));
#endif
        if ((result = write_registers((pid_t)child, &registers)) < 0) return result;
        if ((result = syscall_stop(thread, deadline, &info)) < 0) return result;
    } else {
        if (!WIFSTOPPED(status) || WSTOPSIG(status) != (SIGTRAP | 0x80)) return -EPROTO;
        if (ptrace(PTRACE_GET_SYSCALL_INFO, thread, sizeof(info), &info) < 0) return -errno;
    }
    if (info.op != PTRACE_SYSCALL_INFO_EXIT || info.arch != KNIX_AUDIT_ARCH ||
        (child != 0 ? info.exit.rval != (int64_t)child : info.exit.rval >= 0)) return -EPROTO;
    *out = info.exit.rval;
    return write_registers(thread, &stopped);
}

int32_t knix_native_exit_thread(int32_t thread, int32_t code, int64_t deadline) {
    const uint64_t args[6] = {(uint64_t)code, 0, 0, 0, 0, 0};
    guest_registers stopped;
    int result = enter_worker_syscall(thread, SYS_exit, args, deadline, &stopped);
    if (result < 0) return result;
    int status;
    if ((result = advance_syscall(thread, deadline, &status)) < 0) return result;
    if (!WIFSTOPPED(status) || (unsigned int)status >> 16 != PTRACE_EVENT_EXIT) return -EPROTO;
    unsigned long exit_status;
    result = finish_exit_stop(thread, &exit_status);
    if (result < 0) return result;
    return WIFEXITED((int)exit_status) && WEXITSTATUS((int)exit_status) == code ? 0 : -EPROTO;
}

int32_t knix_native_pages(int32_t pid, int32_t action, uint64_t address, uint64_t length,
                         uint64_t protection, int32_t file, uint64_t offset, int32_t replace,
                         int64_t deadline, int64_t *out) {
    const uint64_t limit = KNIX_ARENA_BASE + KNIX_ARENA_SIZE;
    const uint64_t user_limit = UINT64_C(0x800000000000);
    const int in_arena = address >= KNIX_ARENA_BASE && address < limit && length <= limit - address;
    const int seal_image = action == 1 && protection == PROT_READ && address >= 65536 &&
                           address < user_limit && length <= user_limit - address &&
                           length <= KNIX_ARENA_SIZE;
    if ((!in_arena && !seal_image) || length == 0 ||
        ((address | length) & 4095) != 0 || protection > 7 || (protection & 6) == 6 ||
        action < 0 || action > 2 || file < -1 || file >= KNIX_MAX_FILES ||
        offset > INT64_MAX || (offset & 4095) != 0 || (replace != 0 && replace != 1) ||
        (action != 0 && (file != -1 || offset != 0 || replace))) return -EINVAL;

    const uint64_t numbers[] = {SYS_mmap, SYS_mprotect, SYS_munmap};
    const uint64_t flags = MAP_PRIVATE | (replace ? MAP_FIXED : MAP_FIXED_NOREPLACE) |
                           (file < 0 ? MAP_ANONYMOUS : 0);
    const uint64_t args[6] = {address, length, protection, flags,
                              file < 0 ? UINT64_MAX : (uint64_t)(KNIX_BACKING_FD + file), offset};
    const int status = run_worker_syscall(pid, numbers[action], args, deadline, out);
    if (status < 0) return status;
    if (*out >= 0 && ((action == 0 && (uint64_t)*out != address) ||
                      (action != 0 && *out != 0))) return -EPROTO;
    return 0;
}

int32_t knix_native_signal_op(int32_t pid, int32_t operation, struct knix_words words,
                             int64_t deadline, int64_t *out) {
    const uint64_t numbers[] = {SYS_rt_sigaction, SYS_rt_sigpending, SYS_sigaltstack, SYS_rt_sigreturn};
    if (operation < 0 || operation >= (int32_t)(sizeof(numbers) / sizeof(numbers[0])) ||
        words.len != 6) return -EINVAL;
    return run_worker_syscall(pid, numbers[operation], words.data, deadline, out);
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

int64_t knix_native_start(struct knix_bytes image, struct knix_words plan,
                         struct knix_bytes stack, struct knix_bytes files,
                         struct knix_words file_layout, int64_t deadline) {
    (void)image; (void)plan; (void)stack; (void)files; (void)file_layout; (void)deadline;
    return -ENOSYS;
}

#if !defined(KNIX_PARTITION_TRANSPORT)
int32_t knix_native_next(int32_t group, int32_t pid, int64_t deadline, struct knix_words frame,
                         int32_t delivery, int32_t quantum_ms) {
    (void)group; (void)pid; (void)deadline; (void)frame; (void)delivery; (void)quantum_ms;
    return -ENOSYS;
}

int32_t knix_native_reply(int32_t pid, int64_t value) {
    (void)pid; (void)value;
    return -ENOSYS;
}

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

#if !defined(KNIX_LINUX_TRACER)
int32_t knix_native_pages(int32_t pid, int32_t action, uint64_t address, uint64_t length,
                         uint64_t protection, int32_t file, uint64_t offset, int32_t replace,
                         int64_t deadline, int64_t *out) {
    (void)pid; (void)action; (void)address; (void)length; (void)protection;
    (void)file; (void)offset; (void)replace; (void)deadline; (void)out;
    return -ENOSYS;
}
#endif

#if (!defined(KNIX_LINUX_TRACER) || !defined(__x86_64__)) && !defined(KNIX_PARTITION_TRANSPORT)
int32_t knix_native_set_fs(int32_t pid, uint64_t address) {
    (void)pid; (void)address;
    return -ENOSYS;
}
#endif

#if !defined(KNIX_LINUX_TRACER)
int32_t knix_native_clone(int32_t thread, uint64_t flags, uint64_t stack, uint64_t tls,
                         int64_t deadline, int64_t *out) {
    (void)thread; (void)flags; (void)stack; (void)tls; (void)deadline; (void)out;
    return -ENOSYS;
}

int32_t knix_native_exit_thread(int32_t thread, int32_t code, int64_t deadline) {
    (void)thread; (void)code; (void)deadline;
    return -ENOSYS;
}

int32_t knix_native_signal_op(int32_t pid, int32_t operation, struct knix_words words,
                             int64_t deadline, int64_t *out) {
    (void)pid; (void)operation; (void)words; (void)deadline; (void)out;
    return -ENOSYS;
}
#endif
