#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
int main(void) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    CHECK(sigprocmask(SIG_BLOCK, &set, NULL) == 0);
    int fd = signalfd(-1, &set, SFD_NONBLOCK|SFD_CLOEXEC);
    CHECK(fd >= 0);
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event watch = {.events = EPOLLIN, .data.u64 = 42}, event;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &watch) == 0);
    struct signalfd_siginfo info;
    CHECK(read(fd, &info, sizeof info) < 0 && errno == EAGAIN);
    CHECK(kill(getpid(), SIGUSR1) == 0);
    CHECK(epoll_wait(ep, &event, 1, 1000) == 1 && event.data.u64 == 42);
    CHECK(read(fd, &info, sizeof info) == sizeof info);
    CHECK(info.ssi_signo == SIGUSR1 && info.ssi_pid == (unsigned)getpid());
    CHECK(epoll_wait(ep, &event, 1, 0) == 0);
    puts("blocked signal fd ok");
    return 0;
}
