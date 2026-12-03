#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum { FUTEX_WAIT = 0, FUTEX_WAKE = 1 };
static const uint32_t waiters = UINT32_C(0x80000000);
static const uint32_t owner_died = UINT32_C(0x40000000);

struct robust_head {
    uintptr_t next;
    intptr_t offset;
    uintptr_t pending;
};

static struct robust_head pending_head;
static struct pending_futex {
    _Atomic uint32_t word;
    uintptr_t next;
} pending_lock;
static pthread_mutex_t mutex;
static atomic_int owner, release;

enum TestMode { POSIX_MUTEX, PENDING_LOCK, PENDING_UNLOCK };

static void *hold_lock(void *argument) {
    enum TestMode mode = *(const enum TestMode *)argument;
    int tid = (int)syscall(SYS_gettid);
    int error = 0;
    if (mode == POSIX_MUTEX) {
        error = pthread_mutex_lock(&mutex);
    } else {
        pending_head.next = (uintptr_t)&pending_head;
        pending_head.offset = -(intptr_t)offsetof(struct pending_futex, next);
        pending_head.pending = (uintptr_t)&pending_lock.next;
        if (mode == PENDING_LOCK) {
            /* Exercise a pending entry on a circular list that never reaches the head. */
            pending_head.next = pending_head.pending;
            pending_lock.next = pending_head.pending;
        }
        atomic_store(&pending_lock.word, mode == PENDING_LOCK ? waiters | (uint32_t)tid : 0);
        error = (int)syscall(SYS_set_robust_list, &pending_head, sizeof(pending_head));
    }
    atomic_store(&owner, error == 0 ? tid : -1);
    if (error != 0) return NULL;
    while (!atomic_load(&release)) syscall(SYS_futex, &release, FUTEX_WAIT, 0, NULL, NULL, 0);

    /* Give the caller time to park on the lock before the thread exits. */
    struct timespec delay = { .tv_nsec = 100000000 };
    int timer = 0;
    syscall(SYS_futex, &timer, FUTEX_WAIT, 0, &delay, NULL, 0);
    syscall(SYS_exit, 0);
    return NULL;
}

int main(int argc, char **argv) {
    enum TestMode mode = argc == 1 ? POSIX_MUTEX : strcmp(argv[1], "pending") == 0 ? PENDING_LOCK : PENDING_UNLOCK;
    if (syscall(SYS_set_robust_list, NULL, sizeof(struct robust_head) - 1) != -1 || errno != EINVAL) return 10;
    if (mode == POSIX_MUTEX) {
        pthread_mutexattr_t attr;
        if (pthread_mutexattr_init(&attr) != 0 ||
            pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST) != 0 ||
            pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED) != 0 ||
            pthread_mutex_init(&mutex, &attr) != 0 || pthread_mutexattr_destroy(&attr) != 0) return 11;
    }
    pthread_t thread;
    if (pthread_create(&thread, NULL, hold_lock, &mode) != 0) return 12;
    int tid;
    while ((tid = atomic_load(&owner)) == 0) { }
    if (tid < 0) return 13;
    void *head = NULL;
    size_t length = 0;
    if (syscall(SYS_get_robust_list, tid, &head, &length) != 0 || head == NULL || length != sizeof(pending_head) ||
        (mode != POSIX_MUTEX && head != &pending_head)) return 14;
    if (syscall(SYS_get_robust_list, -1, &head, &length) != -1 || errno != ESRCH) return 15;
    if (syscall(SYS_get_robust_list, tid, NULL, &length) != -1 || errno != EFAULT) return 16;

    atomic_store(&release, 1);
    syscall(SYS_futex, &release, FUTEX_WAKE, 1, NULL, NULL, 0);
    if (mode == POSIX_MUTEX) {
        if (pthread_mutex_lock(&mutex) != EOWNERDEAD || pthread_mutex_consistent(&mutex) != 0 ||
            pthread_mutex_unlock(&mutex) != 0 || pthread_mutex_lock(&mutex) != 0 ||
            pthread_mutex_unlock(&mutex) != 0 || pthread_mutex_destroy(&mutex) != 0) return 17;
    } else {
        struct timespec limit = { .tv_sec = 2 };
        uint32_t before = mode == PENDING_LOCK ? waiters | (uint32_t)tid : 0;
        uint32_t after = mode == PENDING_LOCK ? waiters | owner_died : 0;
        if (syscall(SYS_futex, &pending_lock.word, FUTEX_WAIT, before, &limit, NULL, 0) != 0 ||
            atomic_load(&pending_lock.word) != after) return 18;
    }
    const char message[] = "guest robust futex recovery passed\n";
    return write(1, message, sizeof(message) - 1) == sizeof(message) - 1 ? 42 : 19;
}
