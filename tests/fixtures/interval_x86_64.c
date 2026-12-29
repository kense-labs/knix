#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
static volatile sig_atomic_t received;
static void handle(int n) { received = n; }

int main(void) {
    struct sigaction sa = {.sa_handler = handle};
    CHECK(sigemptyset(&sa.sa_mask) == 0);
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
    CHECK(kill(getpid(), SIGUSR1) == 0 && received == SIGUSR1);
    CHECK(sigaction(SIGALRM, &sa, NULL) == 0);
    struct itimerval once = {.it_value.tv_usec = 50000}, previous;
    CHECK(setitimer(ITIMER_REAL, &once, &previous) == 0);
    CHECK(!previous.it_value.tv_sec && !previous.it_value.tv_usec);
    CHECK(poll(NULL, 0, 2000) == -1 && errno == EINTR);
    CHECK(received == SIGALRM);
    CHECK(getitimer(ITIMER_REAL, &previous) == 0 && !previous.it_value.tv_usec);
    puts("signal return and guest timer ok");
    return 0;
}
