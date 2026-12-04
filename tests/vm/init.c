#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>

static pid_t launch(char *const argv[], int stdout_fd) {
    pid_t pid = fork();
    if (pid == 0) {
        if (stdout_fd >= 0 && dup2(stdout_fd, STDOUT_FILENO) < 0) _exit(127);
        if (setgid(1000) < 0 || setuid(1000) < 0) _exit(127);
        execv(argv[0], argv);
        _exit(127);
    }
    return pid;
}

static int check(const char *name, char *const argv[], int wanted, int stdout_fd) {
    int status;
    pid_t pid = launch(argv, stdout_fd);
    if (pid < 0 || waitpid(pid, &status, 0) != pid) return 0;
    int observed = WIFEXITED(status) ? WEXITSTATUS(status) :
                   WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1;
    printf("VM %s: exit=%d expected=%d\n", name, observed, wanted);
    return observed == wanted;
}

static int check_blocked_sigchld(char *const argv[]) {
    sigset_t blocked, previous;
    if (sigemptyset(&blocked) < 0 || sigaddset(&blocked, SIGCHLD) < 0 ||
        sigprocmask(SIG_BLOCK, &blocked, &previous) < 0) return 0;
    const int ok = check("guest with inherited SIGCHLD mask", argv, 42, -1);
    return sigprocmask(SIG_SETMASK, &previous, NULL) == 0 && ok;
}

static int check_directories(void) {
    char *native[] = {"/directories", "/tree", NULL};
    char *guest[] = {"/knix", "run", "--ro", "/tree/top", "/tree/top",
                     "--ro", "/tree/sub/one", "/tree/sub/one", "--ro", "/tree/sub/two", "/tree/sub/two",
                     "--", "/directories", "/tree", "guest", NULL};
    int ok = check("musl directory native", native, 42, -1);
    ok &= check("musl directory guest", guest, 42, -1);
    if (access("/directories-glibc", X_OK) != 0) return ok;
#if defined(__aarch64__)
    char *loader = "/lib/ld-linux-aarch64.so.1";
    char *libc = "/lib/aarch64-linux-gnu/libc.so.6";
    char *usr_libc = "/usr/lib/aarch64-linux-gnu/libc.so.6";
#else
    char *loader = "/lib64/ld-linux-x86-64.so.2";
    char *libc = "/lib/x86_64-linux-gnu/libc.so.6";
    char *usr_libc = "/usr/lib/x86_64-linux-gnu/libc.so.6";
#endif
    native[0] = "/directories-glibc";
    char *dynamic[] = {"/knix", "run", "--ro", loader, loader, "--ro", libc, libc, "--ro", usr_libc, libc,
                       "--ro", "/tree/top", "/tree/top", "--ro", "/tree/sub/one", "/tree/sub/one",
                       "--ro", "/tree/sub/two", "/tree/sub/two", "--", "/directories-glibc", "/tree", "guest", NULL};
    ok &= check("glibc directory native", native, 42, -1);
    return ok & check("glibc directory guest", dynamic, 42, -1);
}

static int check_cleanup(char *const argv[], int expected_threads) {
    pid_t controller = launch(argv, -1);
    if (controller < 0) return 0;
    char path[128];
    snprintf(path, sizeof(path), "/proc/%d/task/%d/children", controller, controller);
    int worker = 0;
    int found = 0;
    for (int i = 0; i < 200 && !found; ++i) {
        if (worker <= 0) {
            FILE *children = fopen(path, "r");
            if (children) {
                if (fscanf(children, "%d", &worker) != 1) worker = 0;
                fclose(children);
            }
        }
        if (worker > 0) {
            char worker_path[128];
            snprintf(worker_path, sizeof(worker_path), "/proc/%d/status", worker);
            FILE *status = fopen(worker_path, "r");
            if (status) {
                char line[128];
                int threads = 0;
                while (fgets(line, sizeof(line), status)) {
                    if (sscanf(line, "Threads: %d", &threads) == 1) break;
                }
                fclose(status);
                found = threads >= expected_threads;
            }
        }
        if (!found) usleep(10000);
    }
    int descriptor = worker > 0 ? (int)syscall(SYS_pidfd_open, worker, 0) : -1;
    kill(controller, SIGKILL);
    waitpid(controller, NULL, 0);
    if (descriptor < 0) return 0;
    struct pollfd event = {descriptor, POLLIN, 0};
    int exited = poll(&event, 1, 3000) == 1;
    close(descriptor);
    if (exited) (void)waitpid(worker, NULL, WNOHANG);
    printf("VM controller crash cleanup (%d worker tasks): %s\n",
           expected_threads, exited && found ? "pass" : "fail");
    return exited && found;
}

static int check_profile(void) {
#if defined(__aarch64__)
    char *inspect[] = {"/knix", "inspect", "/hello-arm64", NULL};
    char *native[] = {"/hello-arm64", "/data", NULL};
    char *guest[] = {"/knix", "run", "--ro", "/input", "/data", "--", "/hello-arm64", "/input", NULL};
    char *denied[] = {"/knix", "run", "--", "/hello-arm64", "/data", NULL};
    char *other[] = {"/knix", "run", "--", "/hello-x86", NULL};
    char *fault[] = {"/knix", "run", "--", "/fault-arm64", NULL};
    char *loop[] = {"/knix", "run", "--", "/loop-arm64", NULL};
    char *network_native[] = {"/network-arm64", NULL};
    char *network_guest[] = {"/knix", "run", "--", "/network-arm64", NULL};
    char *static_native[] = {"/static-c", NULL};
    char *static_guest[] = {"/knix", "run", "--", "/static-c", NULL};
    char *pages_native[] = {"/pages-c", "/data", NULL};
    char *pages_guest[] = {"/knix", "run", "--ro", "/input", "/data", "--", "/pages-c", "/input", NULL};
    char *protected_native[] = {"/pages-c", "/data", "readonly", NULL};
    char *protected_guest[] = {"/knix", "run", "--ro", "/input", "/data", "--", "/pages-c", "/input",
                              "readonly", NULL};
    char *signals_native[] = {"/signals-musl", NULL};
    char *signals_guest[] = {"/knix", "run", "--", "/signals-musl", NULL};
    char *pthread_native[] = {"/pthread-musl", NULL};
    char *pthread_guest[] = {"/knix", "run", "--", "/pthread-musl", NULL};
    char *thread_loop[] = {"/knix", "run", "--", "/pthread-musl", "spin", NULL};
    char *futex_native[] = {"/futex-signals-c", NULL};
    char *futex_guest[] = {"/knix", "run", "--", "/futex-signals-c", NULL};
    char *restart_native[] = {"/futex-signals-c", "restart", NULL};
    char *restart_guest[] = {"/knix", "run", "--", "/futex-signals-c", "restart", NULL};
    int ok = check("AArch64 inspect", inspect, 0, -1);
    ok &= check("AArch64 native", native, 42, -1);
    ok &= check("AArch64 guest", guest, 42, -1);
    ok &= check_blocked_sigchld(guest);
    ok &= check("AArch64 file without grant", denied, 98, -1);
    ok &= check("AArch64 network native", network_native, 0, -1);
    ok &= check("AArch64 network denied", network_guest, 42, -1);
    ok &= check("AArch64 architecture mismatch", other, 126, -1);
    ok &= check("AArch64 fault", fault, 132, -1);
    ok &= check("AArch64 deadline", loop, 124, -1);
    ok &= check_cleanup(loop, 1);
    ok &= check("AArch64 static TLS native", static_native, 42, -1);
    ok &= check("AArch64 static TLS guest", static_guest, 42, -1);
    ok &= check("AArch64 stat and pages native", pages_native, 42, -1);
    ok &= check("AArch64 stat and pages guest", pages_guest, 42, -1);
    ok &= check("AArch64 page protection native", protected_native, 139, -1);
    ok &= check("AArch64 page protection guest", protected_guest, 139, -1);
    ok &= check("AArch64 musl signals native", signals_native, 42, -1);
    ok &= check("AArch64 musl signals guest", signals_guest, 42, -1);
    ok &= check("AArch64 musl pthread native", pthread_native, 42, -1);
    ok &= check("AArch64 musl pthread guest", pthread_guest, 42, -1);
    ok &= check_cleanup(thread_loop, 2);
    ok &= check("AArch64 futex interruption native", futex_native, 42, -1);
    ok &= check("AArch64 futex interruption guest", futex_guest, 42, -1);
    ok &= check("AArch64 futex restart native", restart_native, 42, -1);
    ok &= check("AArch64 futex restart guest", restart_guest, 42, -1);
    if (access("/dynamic-glibc", X_OK) == 0) {
        char *loader = "/lib/ld-linux-aarch64.so.1";
        char *library = "/lib/aarch64-linux-gnu/libc.so.6";
        char *dynamic_native[] = {"/dynamic-glibc", NULL};
        char *dynamic_denied[] = {"/knix", "run", "--", "/dynamic-glibc", NULL};
        char *dynamic_guest[] = {
            "/knix", "run", "--ro", loader, loader, "--ro", library, library,
            "--ro", "/usr/lib/aarch64-linux-gnu/libc.so.6", library, "--", "/dynamic-glibc", NULL
        };
        ok &= check("AArch64 dynamic glibc native", dynamic_native, 42, -1);
        ok &= check("AArch64 dynamic glibc guest", dynamic_guest, 42, -1);
        ok &= check("AArch64 interpreter denied", dynamic_denied, 126, -1);
        const size_t program = sizeof(dynamic_guest) / sizeof(dynamic_guest[0]) - 2;
        dynamic_native[0] = dynamic_guest[program] = "/pthread-glibc";
        ok &= check("AArch64 glibc pthread native", dynamic_native, 42, -1);
        ok &= check("AArch64 glibc pthread guest", dynamic_guest, 42, -1);
        dynamic_native[0] = dynamic_guest[program] = "/robust-glibc";
        ok &= check("AArch64 glibc robust mutex native", dynamic_native, 42, -1);
        ok &= check("AArch64 glibc robust mutex guest", dynamic_guest, 42, -1);
        dynamic_native[0] = dynamic_guest[program] = "/signals-glibc";
        ok &= check("AArch64 glibc signals native", dynamic_native, 42, -1);
        ok &= check("AArch64 glibc signals guest", dynamic_guest, 42, -1);
    }
#else
    char *inspect[] = {"/knix", "inspect", "/hello", NULL};
    char *hello[] = {"/knix", "run", "--", "/hello", "x", NULL};
    char *fault[] = {"/knix", "run", "--", "/fault", NULL};
    char *loop[] = {"/knix", "run", "--", "/loop", NULL};
    char *bad[] = {"/knix", "run", "--", "/bad", NULL};
    char *files_native[] = {"/files", "/data", NULL};
    char *files_guest[] = {"/knix", "run", "--ro", "/input", "/data", "--", "/files", "/input", NULL};
    char *policy[] = {"/knix", "run", "--ro", "/input", "/data", "--", "/policy", NULL};
    char *static_native[] = {"/static-c", NULL};
    char *static_guest[] = {"/knix", "run", "--", "/static-c", NULL};
    char *quota[] = {"/knix", "run", "--", "/quota", NULL};
    char *snp[] = {"/knix-snp-report", "/challenge", "/tmp/report", NULL};
    char *snp_short[] = {"/knix-snp-report", "/data", "/tmp/report", NULL};

    char *dynamic_native[] = {"/dynamic-entry", NULL};
    char *dynamic_guest[] = {"/knix", "run", "--ro", "/interpreter", "/interpreter", "--", "/dynamic-entry", NULL};
    char *dynamic_denied[] = {"/knix", "run", "--", "/dynamic-entry", NULL};
    char *short_native[] = {"/short_read", "/data", NULL};
    char *short_guest[] = {"/knix", "run", "--ro", "/input", "/data", "--", "/short_read", "/input", NULL};
    char *pages_native[] = {"/pages", NULL};
    char *pages_guest[] = {"/knix", "run", "--", "/pages", NULL};
    char *protected_native[] = {"/protected_page", NULL};
    char *protected_guest[] = {"/knix", "run", "--", "/protected_page", NULL};
    char *file_pages_native[] = {"/file_pages", "/data", NULL};
    char *file_pages_guest[] = {"/knix", "run", "--ro", "/input", "/data", "--", "/file_pages", "/input", NULL};
    char *file_eof_native[] = {"/file_eof", "/data", NULL};
    char *file_eof_guest[] = {"/knix", "run", "--ro", "/input", "/data", "--", "/file_eof", "/input", NULL};
    char *eof_write_native[] = {"/file_eof_write", "/data", NULL};
    char *eof_write_guest[] = {"/knix", "run", "--ro", "/input", "/data", "--", "/file_eof_write", "/input", NULL};
    char *signals_native[] = {"/signals", NULL};
    char *signals_guest[] = {"/knix", "run", "--", "/signals", NULL};
    char *threads_native[] = {"/threads", NULL};
    char *threads_guest[] = {"/knix", "run", "--", "/threads", NULL};
    char *thread_exit_native[] = {"/thread_exit", NULL};
    char *thread_exit_guest[] = {"/knix", "run", "--", "/thread_exit", NULL};
    char *thread_loop[] = {"/knix", "run", "--", "/thread_exit", "loop", NULL};
    char *futex_native[] = {"/futex", NULL};
    char *futex_guest[] = {"/knix", "run", "--", "/futex", NULL};
    char *futex_signal_native[] = {"/futex_signal", NULL};
    char *futex_signal_guest[] = {"/knix", "run", "--", "/futex_signal", NULL};
    char *futex_restart_native[] = {"/futex_signal", "restart", NULL};
    char *futex_restart_guest[] = {"/knix", "run", "--", "/futex_signal", "restart", NULL};
    char *pthread_native[] = {"/pthread-musl", NULL};
    char *pthread_guest[] = {"/knix", "run", "--", "/pthread-musl", NULL};

    int discard = open("/dev/null", O_WRONLY | O_CLOEXEC);
    int pipe_fd[2];
    int ok = check("inspect", inspect, 0, -1);
    ok &= check("hello", hello, 42, -1);
    ok &= check_blocked_sigchld(hello);
    ok &= check("fault", fault, 132, -1);
    const struct { char *program; int status; } exceptions[] = {
        {"/divide_zero", 136}, {"/breakpoint", 133}, {"/single_step", 133},
    };
    for (size_t i = 0; i < sizeof(exceptions) / sizeof(exceptions[0]); ++i) {
        char *native[] = {exceptions[i].program, NULL};
        char *guest[] = {"/knix", "run", "--", exceptions[i].program, NULL};
        char label[64];
        snprintf(label, sizeof(label), "%s native", exceptions[i].program + 1);
        ok &= check(label, native, exceptions[i].status, -1);
        snprintf(label, sizeof(label), "%s guest", exceptions[i].program + 1);
        ok &= check(label, guest, exceptions[i].status, -1);
    }
    const struct { char *program; int status; } caught[] = {
        {"/sync_invalid_opcode", 42}, {"/sync_divide", 42}, {"/sync_protection", 42},
        {"/sync_unmapped_page", 42}, {"/sync_repair_page", 42}, {"/sync_missing_stack", 42},
        {"/sync_blocked_fault", 132}, {"/sync_ignored_fault", 132},
    };
    for (size_t i = 0; i < sizeof(caught) / sizeof(caught[0]); ++i) {
        char *native[] = {caught[i].program, NULL};
        char *guest[] = {"/knix", "run", "--", caught[i].program, NULL};
        char label[64];
        snprintf(label, sizeof(label), "%s native", caught[i].program + 1);
        ok &= check(label, native, caught[i].status, -1);
        snprintf(label, sizeof(label), "%s guest", caught[i].program + 1);
        ok &= check(label, guest, caught[i].status, -1);
    }
    char *bus_native[] = {"/sync_file_hole", "/data", NULL};
    char *bus_guest[] = {"/knix", "run", "--ro", "/input", "/data", "--", "/sync_file_hole", "/input", NULL};
    ok &= check("caught file fault native", bus_native, 42, -1);
    ok &= check("caught file fault guest", bus_guest, 42, -1);
    ok &= check("deadline", loop, 124, -1);
    ok &= check("malformed", bad, 126, -1);
    ok &= check("SNP invalid challenge", snp_short, 2, -1);
    ok &= check("SNP unavailable in ordinary VM", snp, 125, -1);
    ok &= access("/tmp/report", F_OK) != 0;
    ok &= check("files native", files_native, 0, -1);
    ok &= check("files guest", files_guest, 0, -1);
    ok &= check("policy", policy, 0, -1);
    ok &= check("static TLS native", static_native, 42, -1);
    ok &= check("static TLS guest", static_guest, 42, -1);
    ok &= discard >= 0 && check("output quota", quota, 0, discard);
    if (discard >= 0) close(discard);
    if (pipe2(pipe_fd, O_CLOEXEC) == 0) {
        ok &= check("blocked output deadline", quota, 124, pipe_fd[1]);
        close(pipe_fd[0]);
        close(pipe_fd[1]);
    } else {
        ok = 0;
    }
    ok &= check_cleanup(loop, 1);
    ok &= check("interpreter native", dynamic_native, 42, -1);
    ok &= check("interpreter guest", dynamic_guest, 42, -1);
    ok &= check("interpreter denied", dynamic_denied, 126, -1);
    ok &= check("cross-page native", short_native, 0, -1);
    ok &= check("cross-page guest", short_guest, 0, -1);
    ok &= check("page operations native", pages_native, 0, -1);
    ok &= check("page operations guest", pages_guest, 0, -1);
    ok &= check("page protection native", protected_native, 139, -1);
    ok &= check("page protection guest", protected_guest, 139, -1);
    ok &= check("file mapping native", file_pages_native, 0, -1);
    ok &= check("file mapping guest", file_pages_guest, 0, -1);
    ok &= check("file page beyond EOF native", file_eof_native, 135, -1);
    ok &= check("file page beyond EOF guest", file_eof_guest, 135, -1);
    ok &= check("forbidden file write beyond EOF native", eof_write_native, 139, -1);
    ok &= check("forbidden file write beyond EOF guest", eof_write_guest, 139, -1);
    ok &= check("signals native", signals_native, 42, -1);
    ok &= check("signals guest", signals_guest, 42, -1);
    ok &= check("threads native", threads_native, 42, -1);
    ok &= check("threads guest", threads_guest, 42, -1);
    ok &= check("thread leader exit native", thread_exit_native, 17, -1);
    ok &= check("thread leader exit guest", thread_exit_guest, 17, -1);
    ok &= check_cleanup(thread_loop, 2);
    ok &= check("futex native", futex_native, 42, -1);
    ok &= check("futex guest", futex_guest, 42, -1);
    ok &= check("futex interruption native", futex_signal_native, 42, -1);
    ok &= check("futex interruption guest", futex_signal_guest, 42, -1);
    ok &= check("futex restart native", futex_restart_native, 42, -1);
    ok &= check("futex restart guest", futex_restart_guest, 42, -1);
    ok &= check("musl pthread native", pthread_native, 42, -1);
    ok &= check("musl pthread guest", pthread_guest, 42, -1);
    if (access("/dynamic-glibc", X_OK) == 0) {
        const char *loader = "/lib64/ld-linux-x86-64.so.2";
        const char *library = "/lib/x86_64-linux-gnu/libc.so.6";
        char *dynamic_native[] = {"/dynamic-glibc", NULL};
        char *dynamic_guest[] = {
            "/knix", "run", "--ro", (char *)loader, (char *)loader,
            "--ro", (char *)library, (char *)library,
            "--ro", "/usr/lib/x86_64-linux-gnu/libc.so.6", (char *)library,
            "--", "/dynamic-glibc", NULL
        };
        ok &= check("dynamic glibc native", dynamic_native, 42, -1);
        ok &= check("dynamic glibc guest", dynamic_guest, 42, -1);
        const size_t program = sizeof(dynamic_guest) / sizeof(dynamic_guest[0]) - 2;
        dynamic_native[0] = dynamic_guest[program] = "/pthread-glibc";
        ok &= check("glibc pthread native", dynamic_native, 42, -1);
        ok &= check("glibc pthread guest", dynamic_guest, 42, -1);
        dynamic_native[0] = dynamic_guest[program] = "/robust-glibc";
        ok &= check("glibc robust mutex native", dynamic_native, 42, -1);
        ok &= check("glibc robust mutex guest", dynamic_guest, 42, -1);
    }
#endif
    return ok;
}

int main(void) {
    setbuf(stdout, NULL);
    int ok = mount("proc", "/proc", "proc", 0, NULL) == 0;
    const struct rlimit no_core = {0, 0};
    ok &= setrlimit(RLIMIT_CORE, &no_core) == 0;
    ok &= check_directories();
    char *clone_native[] = {"/clone3", NULL};
    char *clone_guest[] = {"/knix", "run", "--", "/clone3", NULL};
    ok &= check("clone3 native", clone_native, 42, -1);
    ok &= check("clone3 guest", clone_guest, 42, -1);
    char *robust_native[] = {"/robust-musl", NULL, NULL};
    char *robust_guest[] = {"/knix", "run", "--", "/robust-musl", NULL, NULL};
    ok &= check("musl robust mutex native", robust_native, 42, -1);
    ok &= check("musl robust mutex guest", robust_guest, 42, -1);
    robust_native[1] = robust_guest[4] = "pending";
    ok &= check("robust pending lock native", robust_native, 42, -1);
    ok &= check("robust pending lock guest", robust_guest, 42, -1);
    robust_native[1] = robust_guest[4] = "unlocked";
    ok &= check("robust pending unlock native", robust_native, 42, -1);
    ok &= check("robust pending unlock guest", robust_guest, 42, -1);
    ok &= check_profile();
    puts(ok ? "KNIX_VM_PASS" : "KNIX_VM_FAIL");
    reboot(RB_POWER_OFF);
    return 1;
}
