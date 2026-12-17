// Send two descriptors for an unlinked file to a process that never opened it.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>

static const size_t page = 16384;
static int transfer(int socket, int *fds) {
    char byte = 'K';
    struct iovec iov = {&byte, 1};
    union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(2*sizeof(int))]; } buf = {0};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = buf.bytes,
                         .msg_controllen = sizeof(buf.bytes)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(2*sizeof(int));
    memcpy(CMSG_DATA(c), fds, 2*sizeof(int));
    return sendmsg(socket, &msg, MSG_NOSIGNAL);
}

static int receive(int socket, pid_t sender) {
    char byte = 0;
    struct iovec iov = {&byte, 1};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    if (recvmsg(socket, &msg, 0) != 1 || !(msg.msg_flags & MSG_CTRUNC)) return 11;
    union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(2*sizeof(int))+CMSG_SPACE(sizeof(struct ucred))]; } buf = {0};
    msg.msg_control = buf.bytes;
    msg.msg_controllen = sizeof(buf.bytes);
    if (recvmsg(socket, &msg, MSG_CMSG_CLOEXEC) != 1 || byte != 'K' || msg.msg_flags & MSG_CTRUNC) return 12;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_CREDENTIALS ||
        c->cmsg_len != CMSG_LEN(sizeof(struct ucred))) return 17;
    struct ucred cred;
    memcpy(&cred,CMSG_DATA(c),sizeof(cred));
    if (cred.pid != sender || cred.uid != getuid() || cred.gid != getgid()) return 18;
    c = CMSG_NXTHDR(&msg,c);
    if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
        c->cmsg_len != CMSG_LEN(2*sizeof(int))) return 13;
    int files[2];
    memcpy(files,CMSG_DATA(c),sizeof(files));
    if (files[0] == files[1] || fcntl(files[0], F_GETFD) != FD_CLOEXEC ||
        fcntl(files[1], F_GETFD) != FD_CLOEXEC) return 14;
    if (mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_SHARED,files[0],0) != MAP_FAILED || errno != EACCES) return 15;
    char *ptr = mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_SHARED,files[1],0);
    if (ptr == MAP_FAILED || ptr[0] != 'A') return 16;
    close(files[0]); close(files[1]);
    ptr[0] = 'B';
    msg.msg_controllen = sizeof(buf.bytes);
    if (recvmsg(socket,&msg,0)!=1 || msg.msg_flags & MSG_CTRUNC) return 20;
    c = CMSG_FIRSTHDR(&msg);
    if (!c || !(c=CMSG_NXTHDR(&msg,c)) || c->cmsg_type!=SCM_RIGHTS) return 21;
    memcpy(files,CMSG_DATA(c),sizeof(files));
    struct stat dir;
    if (fstat(files[0],&dir) || !S_ISDIR(dir.st_mode)) return 22;
    if (!(fcntl(files[1],F_GETFL)&O_NONBLOCK)) return 23;
    if (recv(files[1],&byte,1,MSG_DONTWAIT)!=-1 || errno!=EAGAIN) return 24;
    if (write(socket,"R",1)!=1) return 25;
    struct pollfd pf={files[1],POLLIN,0};
    if (poll(&pf,1,500)!=1 || recv(files[1],&byte,1,MSG_DONTWAIT)!=1 || byte!='S') return 26;
    close(files[0]); close(files[1]);
    return 0;
}

// Reproduce the broker handoff over a stream. The sender drops its
// endpoint before the receiver runs, and waits for an explicit round trip.
static int stream_handoff(void) {
    int channel[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, channel)) return 30;
    pid_t child = fork();
    if (child < 0) return 31;
    if (!child) {
        close(channel[0]);
        for (int i = 0; i < 32; ++i) {
            char byte;
            struct iovec vec = {&byte, 1};
            union { struct cmsghdr align; char data[CMSG_SPACE(2*sizeof(int))]; } buf;
            struct msghdr msg = {.msg_iov=&vec, .msg_iovlen=1,
                                 .msg_control=buf.data, .msg_controllen=sizeof(buf.data)};
            usleep(3000);
            if (recvmsg(channel[1], &msg, 0) != 1 || (msg.msg_flags & MSG_CTRUNC)) _exit(32);
            struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
            if (!c || c->cmsg_type != SCM_RIGHTS || c->cmsg_len != CMSG_LEN(2*sizeof(int))) _exit(33);
            int fds[2];
            memcpy(fds, CMSG_DATA(c), sizeof(fds));
            close(fds[0]);
            struct pollfd p = {fds[1], POLLIN, 0};
            if (poll(&p, 1, 0) != 0 || send(fds[1], "R", 1, MSG_NOSIGNAL) != 1) _exit(34);
            int available = -1;
            if (poll(&p, 1, 500) != 1 || ioctl(fds[1], FIONREAD, &available) || available != 1 ||
                read(fds[1], &byte, 1) != 1 || byte != 'S' ||
                ioctl(fds[1], FIONREAD, &available) || available != 0) _exit(35);
            close(fds[1]);
        }
        _exit(0);
    }
    close(channel[1]);
    int result = 0;
    for (int i = 0; i < 32; ++i) {
        int s[2];
        if (socketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK, 0, s)) return 36;
        if (transfer(channel[0], (int[]){s[1],s[1]}) != 1) return 37;
        close(s[1]);
        char ack;
        struct pollfd p = {s[0], POLLIN, 0};
        if (poll(&p, 1, 500) != 1 || read(s[0], &ack, 1) != 1 || ack != 'R' ||
            send(s[0], "S", 1, MSG_NOSIGNAL) != 1) result = 38;
        close(s[0]);
        if (result) break;
    }
    close(channel[0]);
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 39;
    return WEXITSTATUS(status) ? WEXITSTATUS(status) : result;
}

int main(void) {
    int pipefds[2], available = -1;
    char byte;
    if (pipe(pipefds) || write(pipefds[1], "abc", 3) != 3 ||
        ioctl(pipefds[0], FIONREAD, &available) || available != 3 ||
        read(pipefds[0], &byte, 1) != 1 || byte != 'a' ||
        ioctl(pipefds[0], FIONREAD, &available) || available != 2) return 40;
    close(pipefds[0]);
    close(pipefds[1]);
    int handoff = stream_handoff();
    if (handoff) return handoff;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair)) return 1;
    int bad[] = {-1,-1};
    if (transfer(pair[0],bad) != -1 || errno != EBADF) return 2;
    int enabled = 1;
    if (setsockopt(pair[1],SOL_SOCKET,SO_PASSCRED,&enabled,sizeof(enabled))) return 19;
    pid_t sender = getpid();
    pid_t pid = fork();
    if (pid < 0) return 3;
    if (pid == 0) { close(pair[0]); _exit(receive(pair[1],sender)); }
    close(pair[1]);
    int fd = open("/dev/shm/rights",O_CREAT|O_EXCL|O_RDWR,0600);
    if (fd < 0 || ftruncate(fd,page)) return 4;
    int files[] = {open("/dev/shm/rights",O_RDONLY),fd};
    if (files[0] < 0 || unlink("/dev/shm/rights")) return 5;
    volatile char *ptr = mmap(NULL,page,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
    if (ptr == MAP_FAILED) return 6;
    ptr[0] = 'A';
    if (transfer(pair[0],files) != 1 || transfer(pair[0],files) != 1) return 7;
    close(fd); close(files[0]);
    int stream[2];
    if (socketpair(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK,0,stream)) return 27;
    int dir=open("/dev/shm",O_RDONLY|O_DIRECTORY);
    if (dir<0 || transfer(pair[0],(int[]){dir,stream[1]})!=1) return 28;
    close(dir); close(stream[1]);
    char ack;
    struct pollfd waiting={pair[0],POLLIN,0};
    if (poll(&waiting,1,500)==1 && read(pair[0],&ack,1)==1 && ack=='R') {
        if (send(stream[0],"S",1,MSG_NOSIGNAL)!=1) return 29;
    }
    close(stream[0]); close(pair[0]);
    int status;
    if (waitpid(pid,&status,0) != pid || !WIFEXITED(status)) return 8;
    if (WEXITSTATUS(status)) return WEXITSTATUS(status);
    if (ptr[0] != 'B') return 9;
    static const char ok[] = "PASS shared descriptor transfer\n";
    return write(1,ok,sizeof(ok)-1) == sizeof(ok)-1 ? 0 : 10;
}
