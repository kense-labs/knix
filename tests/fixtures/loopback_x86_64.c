// Exchange a binary payload on a fresh ephemeral loopback port. Run on
// native Linux or under Knix with --net loopback. No external interfaces.
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define REQUIRE(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s: %s (errno=%d)\n", name, #expr, errno); goto done; \
} } while (0)

static int exchange(int family, int type, const char *name) {
    struct sockaddr_storage addr = {0};
    socklen_t len;
    if (family == AF_INET6) {
        struct sockaddr_in6 v6 = { .sin6_family=AF_INET6, .sin6_addr=IN6ADDR_LOOPBACK_INIT };
        len = sizeof(v6);
        memcpy(&addr, &v6, len);
    } else {
        struct sockaddr_in v4 = { .sin_family=AF_INET, .sin_addr.s_addr=htonl(INADDR_LOOPBACK) };
        len = sizeof(v4);
        memcpy(&addr, &v4, len);
    }
    int listener = socket(family, type, 0);
    int client = -1, peer = -1, failed = 1;
    const unsigned char payload[] = {0x00, 0x11, 0x2a, 0xff};
    unsigned char reply[sizeof(payload)] = {0};
    struct sockaddr *address = (struct sockaddr *)&addr;
    REQUIRE(listener >= 0);
    REQUIRE(bind(listener, address, len) == 0);
    REQUIRE(getsockname(listener, address, &len) == 0);
    if (type == SOCK_STREAM) REQUIRE(listen(listener, 1) == 0);
    client = socket(family, type, 0);
    REQUIRE(client >= 0);
    REQUIRE(connect(client, address, len) == 0);
    if (type == SOCK_STREAM) {
        peer = accept(listener, NULL, NULL);
        REQUIRE(peer >= 0);
    }
    REQUIRE(send(client, payload, sizeof(payload), 0) == sizeof(payload));
    REQUIRE(recv(peer < 0 ? listener : peer, reply, sizeof(reply), 0) == sizeof(payload));
    REQUIRE(memcmp(payload, reply, sizeof(payload)) == 0);
    printf("%s ok\n", name);
    failed = 0;
done:
    if (peer >= 0) close(peer);
    if (client >= 0) close(client);
    if (listener >= 0) close(listener);
    return failed;
}

int main(void) {
    int fails = exchange(AF_INET, SOCK_STREAM, "tcp4");
    fails += exchange(AF_INET, SOCK_DGRAM, "udp4");
    fails += exchange(AF_INET6, SOCK_STREAM, "tcp6");
    fails += exchange(AF_INET6, SOCK_DGRAM, "udp6");
    return fails;
}
