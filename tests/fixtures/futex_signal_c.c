#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static atomic_int ready;
static atomic_int word;
static volatile sig_atomic_t handled;
static pthread_t main_thread;

static void handler(int signal) {
    if (signal == SIGUSR1) handled = 1;
}

static void *worker(void *unused) {
    (void)unused;
    while (!atomic_load(&ready)) { }
    atomic_int delay_word = 0;
    struct timespec delay = {.tv_nsec = 30000000};
    (void)syscall(SYS_futex, &delay_word, FUTEX_WAIT_PRIVATE, 0, &delay, NULL, 0);
    int error = pthread_kill(main_thread, SIGUSR1);
    (void)syscall(SYS_futex, &delay_word, FUTEX_WAIT_PRIVATE, 0, &delay, NULL, 0);
    atomic_store(&word, 1);
    (void)syscall(SYS_futex, &word, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    return (void *)(intptr_t)error;
}

int main(int argc, char **argv) {
    (void)argv;
    int restart = argc > 1;
    struct sigaction action = {.sa_handler = handler, .sa_flags = restart ? SA_RESTART : 0};
    if (sigemptyset(&action.sa_mask) < 0 || sigaction(SIGUSR1, &action, NULL) < 0) return 91;
    main_thread = pthread_self();
    pthread_t other;
    if (pthread_create(&other, NULL, worker, NULL) != 0) return 92;
    atomic_store(&ready, 1);
    long result = syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
    int error = errno;
    void *thread_result = NULL;
    if (pthread_join(other, &thread_result) != 0 || thread_result != NULL || !handled) return 93;
    if (restart && result != 0) return 94;
    if (!restart && (result != -1 || error != EINTR)) return 95;
    return 42;
}
