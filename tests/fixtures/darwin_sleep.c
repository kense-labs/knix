#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static atomic_int stage;
static void *sleeper(void *arg) {
    struct timespec ts = {0, 300000000};
    atomic_store(&stage, 1);
    int ret = syscall(SYS_nanosleep, &ts, NULL);
    atomic_store(&stage, ret ? -1 : 2);
    return arg;
}

int main(void) {
    pthread_t child;
    struct timespec ts;
    if (pthread_create(&child, NULL, sleeper, NULL)) return 1;
    while (!atomic_load(&stage)) sched_yield();
    // The sibling must be runnable after the worker enters nanosleep.
    for (int i = 0; i < 4; i++) sched_yield();
    if (atomic_load(&stage) != 1) return 2;
    if (pthread_join(child, NULL) || atomic_load(&stage) != 2) return 3;
    ts = (struct timespec){0, 1000000000};
    if (syscall(SYS_nanosleep, &ts, NULL) != -1 || errno != EINVAL) return 4;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 5;
    if (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL)) return 6;
    return 0;
}
