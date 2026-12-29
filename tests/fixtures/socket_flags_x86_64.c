#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s, errno=%d\n", __LINE__, #expr, errno); return 1; \
} } while (0)

int main(void) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    int enabled = 1, disabled = 0;
    struct sockaddr_in local = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t len = sizeof(local);
    CHECK(listener >= 0 && client >= 0);
    CHECK(bind(listener, (struct sockaddr *)&local, len) == 0);
    CHECK(getsockname(listener, (struct sockaddr *)&local, &len) == 0);
    CHECK(listen(listener, 2) == 0);
    CHECK(ioctl(listener, FIONBIO, &enabled) == 0);
    CHECK(accept(listener, NULL, NULL) == -1 && errno == EAGAIN);
    CHECK(connect(client, (struct sockaddr *)&local, len) == 0);
    int server = accept(listener, NULL, NULL);
    CHECK(server >= 0 && (fcntl(server, F_GETFL) & O_NONBLOCK) == 0);
    int alias = dup(server);
    CHECK(alias >= 0);
    CHECK(fcntl(alias, F_SETFL, fcntl(alias, F_GETFL) | O_NONBLOCK) == 0);
    CHECK(fcntl(server, F_GETFL) & O_NONBLOCK);
    char ch;
    CHECK(read(server, &ch, 1) == -1 && errno == EAGAIN);
    CHECK(ioctl(server, FIONBIO, &disabled) == 0);
    CHECK((fcntl(alias, F_GETFL) & O_NONBLOCK) == 0);
    CHECK(write(client, "x", 1) == 1 && read(alias, &ch, 1) == 1 && ch == 'x');
    close(alias);
    close(server);
    close(client);
    close(listener);
    puts("nonblocking tcp ok");
    fflush(stdout);

    int pair[2];
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGIO);
    CHECK(sigprocmask(SIG_BLOCK, &set, NULL) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    CHECK(ioctl(pair[0], FIOASYNC, &enabled) == 0);
    CHECK(fcntl(pair[0], F_SETOWN, getpid()) == 0);
    CHECK(fcntl(pair[0], F_GETOWN) == getpid());
    CHECK(write(pair[1], "y", 1) == 1);
    CHECK(sigpending(&set) == 0 && sigismember(&set, SIGIO) == 1);
    CHECK(read(pair[0], &ch, 1) == 1 && ch == 'y');
    close(pair[0]);
    close(pair[1]);
    puts("unix socket SIGIO ok");
    return 0;
}
