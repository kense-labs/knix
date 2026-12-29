#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

int main(void) {
    int control[2], data[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, control) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, data) == 0);
    char ch = 'a';
    struct iovec io = {.iov_base = &ch, .iov_len = 1};
    struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1};
    CHECK(sendmsg(control[0], &msg, 0) == 1);
    ch = 0;
    CHECK(recvmsg(control[1], &msg, 0) == 1 && ch == 'a' && !msg.msg_controllen);

    union { struct cmsghdr alignment; unsigned char bytes[CMSG_SPACE(sizeof(int))]; } c = {0};
    msg.msg_control = c.bytes;
    msg.msg_controllen = sizeof c.bytes;
    struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), data, sizeof(int));
    CHECK(sendmsg(control[0], &msg, 0) == 1);
    memset(c.bytes, 0, sizeof c.bytes);
    CHECK(recvmsg(control[1], &msg, MSG_CMSG_CLOEXEC) == 1);
    header = CMSG_FIRSTHDR(&msg);
    CHECK(header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS);
    CHECK(header->cmsg_len == CMSG_LEN(sizeof(int)));
    int received;
    memcpy(&received, CMSG_DATA(header), sizeof received);
    CHECK(received != data[0] && received != data[1]);
    CHECK(fcntl(received, F_GETFD) == FD_CLOEXEC);
    CHECK(close(data[0]) == 0);
    CHECK(write(received, "x", 1) == 1);
    CHECK(read(data[1], &ch, 1) == 1 && ch == 'x');
    puts("unix channel messages ok");
    return 0;
}
