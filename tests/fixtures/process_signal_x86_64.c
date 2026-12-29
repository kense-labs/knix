#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

static volatile sig_atomic_t seen;
static void handle(int number) { seen = number; }

int main(void) {
    struct sigaction action = {.sa_handler = handle};
    sigemptyset(&action.sa_mask);
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    sigset_t mask, previous;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    CHECK(sigprocmask(SIG_BLOCK, &mask, &previous) == 0);
    int channel[2];
    CHECK(pipe(channel) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK(write(channel[1], "r", 1) == 1);
        CHECK(sigsuspend(&previous) < 0 && errno == EINTR);
        CHECK(seen == SIGUSR1);
        CHECK(sigprocmask(SIG_BLOCK, NULL, &mask) == 0);
        CHECK(sigismember(&mask, SIGUSR1) == 1);
        _exit(42);
    }
    char ch;
    CHECK(read(channel[0], &ch, 1) == 1 && ch == 'r');
    CHECK(kill(pid, 0) == 0);
    CHECK(kill(pid, SIGUSR1) == 0);
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 42);
    CHECK(kill(pid, 0) == -1 && errno == ESRCH);
    puts("guest process signals ok");
    return 0;
}
