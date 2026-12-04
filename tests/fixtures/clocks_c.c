#include <errno.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int valid_time(const struct timespec *value) {
    return value->tv_sec >= 0 && value->tv_nsec >= 0 && value->tv_nsec < 1000000000;
}

int main(void) {
    struct timespec realtime, first, second;
    if (clock_gettime(CLOCK_REALTIME, &realtime) != 0 || !valid_time(&realtime)) return 81;
    if (clock_gettime(CLOCK_MONOTONIC, &first) != 0 || !valid_time(&first)) return 82;
    if (clock_gettime(CLOCK_MONOTONIC, &second) != 0 || !valid_time(&second)) return 83;
    if (second.tv_sec < first.tv_sec ||
        (second.tv_sec == first.tv_sec && second.tv_nsec < first.tv_nsec)) return 84;

    if (clock_gettime((clockid_t)0x7fffffff, &second) != -1 || errno != EINVAL) return 85;
    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, (struct timespec *)0) != -1 || errno != EFAULT) return 86;

    static const char message[] = "clock contracts passed\n";
    if (write(STDOUT_FILENO, message, sizeof(message) - 1) != sizeof(message) - 1) return 87;
    return 42;
}
