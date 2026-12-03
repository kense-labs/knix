#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <unistd.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static _Thread_local volatile int thread_local = 3;
static atomic_int started;
static atomic_int spin;
static int step;

static void *worker(void *unused) {
    (void)unused;
    atomic_store(&started, 1);
    while (atomic_load(&spin)) { }
    if (thread_local != 3 || pthread_mutex_lock(&lock) != 0) return NULL;
    thread_local = 79;
    step = 1;
    if (pthread_cond_signal(&changed) != 0) return NULL;
    while (step == 1) {
        if (pthread_cond_wait(&changed, &lock) != 0) return NULL;
    }
    if (pthread_mutex_unlock(&lock) != 0) return NULL;
    return (void *)(uintptr_t)thread_local;
}

int main(int argc, char **argv) {
    (void)argv;
    atomic_store(&spin, argc > 1);
    pthread_t other;
    if (pthread_mutex_lock(&lock) != 0 || pthread_create(&other, NULL, worker, NULL) != 0) {
        return 96;
    }
    while (!atomic_load(&started) || atomic_load(&spin)) { }
    while (step == 0) {
        if (pthread_cond_wait(&changed, &lock) != 0) return 97;
    }
    step = 2;
    if (pthread_cond_signal(&changed) != 0 || pthread_mutex_unlock(&lock) != 0) return 98;
    void *result = NULL;
    if (pthread_join(other, &result) != 0 || (uintptr_t)result != 79 || thread_local != 3) {
        return 99;
    }
    const char message[] = "guest pthread condition and join passed\n";
    return write(STDOUT_FILENO, message, sizeof(message) - 1) == sizeof(message) - 1 ? 42 : 100;
}
