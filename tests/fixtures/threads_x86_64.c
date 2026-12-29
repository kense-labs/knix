#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

static _Thread_local int tls;
static int ready;
static int channel[2];

static void *writer(void *parent) {
    if (tls || (intptr_t)parent == syscall(SYS_gettid)) return NULL;
    tls = 42;
    while (!__atomic_load_n(&ready, __ATOMIC_ACQUIRE)) {
        long r = syscall(SYS_futex, &ready, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
        if (r && errno != EAGAIN && errno != EINTR) return NULL;
    }
    if (write(channel[1], "a", 1) != 1) return NULL;
    return (void *)(intptr_t)tls;
}

int main(void) {
    int *p = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) { *p = 42; _exit(0); }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0 && *p == 42);
    CHECK(munmap(p, 4096) == 0);
    CHECK(pipe(channel) == 0);
    tls = 17;
    for (int i = 0; i < 10; i++) {
        pthread_t worker;
        ready = 0;
        CHECK(!pthread_create(&worker, NULL, writer, (void *)syscall(SYS_gettid)));
        __atomic_store_n(&ready, 1, __ATOMIC_RELEASE);
        CHECK(syscall(SYS_futex, &ready, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0) >= 0);
        char ch;
        CHECK(read(channel[0], &ch, 1) == 1 && ch == 'a');
        void *ret;
        CHECK(!pthread_join(worker, &ret) && (intptr_t)ret == 42 && tls == 17);
    }
    puts("threads fork shared ok");
    return 0;
}
