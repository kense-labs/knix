// A shared word stays unchanged. Only a matching wake can release the child.
#define _GNU_SOURCE
#include <linux/futex.h>
#include <sched.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "failed at line %d: %s\n", __LINE__, #expr); return 1; \
} } while (0)

int main(void) {
    int *word = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(word != MAP_FAILED);
    *word = 17;
    int ready[2];
    CHECK(pipe(ready) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(ready[0]);
        struct timespec until;
        CHECK(clock_gettime(CLOCK_REALTIME, &until) == 0);
        until.tv_sec += 5;
        CHECK(write(ready[1], "R", 1) == 1);
        close(ready[1]);
        long result = syscall(SYS_futex, word, FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME,
                              17, &until, NULL, 4);
        _exit(result == 0 && *word == 17 ? 42 : 1);
    }
    close(ready[1]);
    char byte;
    CHECK(read(ready[0], &byte, 1) == 1 && byte == 'R');
    close(ready[0]);
    // The child can still be between write and wait. Retry without changing
    // the word, and check both the bitset and the private key on each pass.
    long woke = 0;
    for (int i = 0; i < 10000 && !woke; ++i) {
        CHECK(syscall(SYS_futex, word, FUTEX_WAKE_BITSET, 1, NULL, NULL, 2) == 0);
        CHECK(syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0) == 0);
        woke = syscall(SYS_futex, word, FUTEX_WAKE_BITSET, 1, NULL, NULL, 4);
        CHECK(woke >= 0);
        if (!woke) sched_yield();
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(woke == 1 && WIFEXITED(status) && WEXITSTATUS(status) == 42);
    CHECK(munmap(word, 4096) == 0);
    puts("fork shared futex ok");
    return 0;
}
