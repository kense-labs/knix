#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s (errno=%d)\n", __LINE__, #expr, errno); return 1; \
} } while (0)

int main(void) {
    int ep = epoll_create1(EPOLL_CLOEXEC);
    int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC | EFD_SEMAPHORE);
    CHECK(ep >= 0 && fd >= 0);
    int alias = dup(fd);
    CHECK(alias >= 0 && (fcntl(alias, F_GETFL) & O_NONBLOCK));
    struct epoll_event watch = { .events = EPOLLIN | EPOLLET, .data.u64 = 0x1122334455667788ULL };
    struct epoll_event ready;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &watch) == 0);
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &watch) == -1 && errno == EEXIST);
    CHECK(epoll_wait(ep, &ready, 1, 1) == 0);
    uint64_t n;
    CHECK(read(fd, &n, 8) == -1 && errno == EAGAIN);
    CHECK(eventfd_write(alias, 2) == 0);
    CHECK(epoll_wait(ep, &ready, 1, 0) == 1 && ready.events == EPOLLIN && ready.data.u64 == watch.data.u64);
    CHECK(epoll_wait(ep, &ready, 1, 0) == 0);
    CHECK(eventfd_read(fd, &n) == 0 && n == 1);
    watch.events = EPOLLONESHOT | EPOLLIN;
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, fd, &watch) == 0);
    CHECK(epoll_wait(ep, &ready, 1, 0) == 1);
    CHECK(epoll_wait(ep, &ready, 1, 0) == 0);
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, fd, &watch) == 0);
    CHECK(epoll_wait(ep, &ready, 1, 0) == 1);
    CHECK(eventfd_read(alias, &n) == 0 && n == 1);
    CHECK(eventfd_write(fd, UINT64_MAX) == -1 && errno == EINVAL);
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, fd, &watch) == 0);
    CHECK(close(fd) == 0 && close(alias) == 0);
    int pair[2];
    CHECK(pipe(pair) == 0 && pair[0] == fd);
    CHECK(write(pair[1], "x", 1) == 1);
    CHECK(epoll_wait(ep, &ready, 1, 0) == 0);
    watch.events = EPOLLIN;
    watch.data.u64 = 42;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, pair[0], &watch) == 0);
    CHECK(epoll_wait(ep, &ready, 1, 0) == 1 && ready.data.u64 == 42 && ready.events == EPOLLIN);
    CHECK(epoll_wait(ep, &ready, 1, 0) == 1);
    char c;
    CHECK(read(pair[0], &c, 1) == 1 && c == 'x');
    CHECK(close(pair[1]) == 0);
    CHECK(epoll_wait(ep, &ready, 1, 0) == 1 && ready.events == EPOLLHUP);
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, pair[0], NULL) == 0);
    CHECK(close(pair[0]) == 0 && close(ep) == 0);
    puts("eventfd epoll ok");
    return 0;
}
