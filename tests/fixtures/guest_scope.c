#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int put(const char *file, const char *data) {
    int fd = open(file, O_WRONLY | O_CLOEXEC);
    if (fd == -1) return errno;
    ssize_t n = write(fd, data, strlen(data));
    int err = n < 0 ? errno : n != (ssize_t)strlen(data) ? EIO : 0;
    close(fd);
    return err;
}

static int child(const char *parent) {
    char target[64] = {0};
    if (readlink("/proc/self/ns/user", target, 63) <= 0 || !strcmp(parent,target)) return 10;
    if (getuid()!=65534 || getgid()!=65534) return 11;
    if (unshare(CLONE_NEWUSER) != -1 || errno != EPERM) return 12;
    if (put("/proc/self/gid_map", "2 1202 1\n") != EPERM) return 13;
    if (put("/proc/self/setgroups", "deny") || put("/proc/self/setgroups","allow") != EPERM) return 14;
    if (put("/proc/self/gid_map", "2 1202 1\n") || getgid()!=2) return 15;
    if (put("/proc/self/uid_map", "0 0 1\n") != EPERM) return 16;
    if (put("/proc/self/uid_map", "3 1201 2\n") != EPERM) return 17;
    if (put("/proc/self/uid_map", "3 1201 1\n") || getuid()!=3) return 18;
    if (put("/proc/self/uid_map", "4 1201 1\n") != EPERM) return 19;
    unsigned hdr[2] = {0x20080522,0}, data[6] = {0};
    if (syscall(SYS_capset,hdr,data) || syscall(SYS_capget,hdr,data) || data[0] || data[1]) return 20;
    data[0] = data[1] = 128;
    if (syscall(SYS_capset,hdr,data)!=-1 || errno!=EPERM) return 21;
    if (syscall(SYS_clone,CLONE_NEWPID|SIGCHLD,0,0,0,0)!=-1 || errno!=EPERM) return 27;
    if (unshare(CLONE_NEWUSER) || getuid()!=65534) return 22;
    if (put("/proc/self/uid_map","4 1201 1\n") != EPERM) return 23;
    if (put("/proc/self/uid_map","4 3 1\n") || getuid()!=4) return 24;
    if (put("/proc/self/gid_map","4 2 1\n") != EPERM) return 25;
    if (syscall(SYS_capset,hdr,(unsigned[6]){0}) || put("/proc/self/setgroups","deny") != EPERM) return 26;
    return 0;
}

int main(void) {
    char target[64] = {0};
    if (readlink("/proc/self/ns/user", target, 63) <= 0) return 1;
    pid_t pid = syscall(SYS_clone, CLONE_NEWUSER|SIGCHLD, 0,0,0,0);
    if (pid < 0) return 2;
    if (pid == 0) _exit(child(target));
    int st;
    if (waitpid(pid,&st,0) != pid || !WIFEXITED(st)) return 3;
    if (WEXITSTATUS(st)) return WEXITSTATUS(st);
    if (getuid()!=1201 || getgid()!=1202) return 4;
    char pid_scope[64] = {0};
    if (readlink("/proc/self/ns/pid",pid_scope,63) <= 0) return 40;
    pid = syscall(SYS_clone,CLONE_NEWUSER|CLONE_NEWPID|SIGCHLD,0,0,0,0);
    if (pid < 0) return 41;
    if (!pid) {
        char inner[64] = {0};
        if (getpid()!=1 || getppid()!=0 || syscall(SYS_gettid)!=1) _exit(42);
        if (readlink("/proc/self/ns/pid",inner,63)<=0 || !strcmp(inner,pid_scope)) _exit(43);
        if (kill(1,0) || kill(2,0)!=-1 || errno!=EPERM) _exit(44);
        pid_t nested=fork();
        if (!nested) _exit(getpid()>1 && getppid()==1 ? 0 : 45);
        if (nested<2 || waitpid(nested,&st,0)!=nested || st) _exit(46);
        int proc=open("/proc",O_RDONLY|O_DIRECTORY);
        if (proc<0) _exit(48);
        pid_t helper=syscall(SYS_clone,CLONE_FS|CLONE_VM|CLONE_VFORK|SIGCHLD,0,0,0,0);
        if (!helper) _exit(chroot("/proc/self/fdinfo/") || chdir("/") ? 49 : 0);
        if (helper<2 || waitpid(helper,&st,0)!=helper || st) _exit(50);
        if (!access("/proc",F_OK) || open("/work",O_RDONLY)>=0 || !stat("/proc",&(struct stat){0})) _exit(51);
        if (openat(proc,"self/fd",O_RDONLY|O_DIRECTORY)<0 || openat(proc,"../work",O_RDONLY)>=0) _exit(52);
        unsigned hdr[2]={0x20080522,0}, limited[6]={1<<21,1<<21};
        if (syscall(SYS_capset,hdr,limited)) _exit(53);
        pid_t isolated=syscall(SYS_clone,CLONE_NEWPID|SIGCHLD,0,0,0,0);
        if (!isolated) _exit(getpid()==1 && getppid()==0 ? 0 : 54);
        if (isolated<2 || waitpid(isolated,&st,0)!=isolated || st) _exit(55);
        _exit(0);
    }
    if (waitpid(pid,&st,0)!=pid || !WIFEXITED(st)) return 47;
    if (WEXITSTATUS(st)) return WEXITSTATUS(st);
    struct stat sb;
    if (stat("/proc/self/task",&sb) || sb.st_nlink != 3) return 5;
    int server = socket(AF_UNIX,SOCK_STREAM,0);
    int client = socket(AF_UNIX,SOCK_STREAM,0);
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    strcpy(addr.sun_path,"/work/socket");
    if (bind(server,(void *)&addr,sizeof(addr)) != -1 || errno!=EACCES) return 30;
    strcpy(addr.sun_path,"/run/user/1201/socket");
    if (bind(server,(void *)&addr,sizeof(addr)) || listen(server,1)) return 31;
    if (connect(client,(void *)&addr,sizeof(addr))) return 32;
    int peer = accept(server,NULL,NULL);
    if (peer < 0) return 33;
    char byte;
    int stream[2];
    if (socketpair(AF_UNIX,SOCK_STREAM,0,stream)) return 56;
    if (recv(stream[0],&byte,1,MSG_DONTWAIT)!=-1 || errno!=EAGAIN) return 57;
    if (send(stream[1],"P",1,MSG_NOSIGNAL)!=1 || recv(stream[0],&byte,1,MSG_PEEK)!=1 || byte!='P') return 58;
    if (read(stream[0],&byte,1)!=1 || byte!='P') return 59;
    if (write(client,"K",1)!=1 || read(peer,&byte,1)!=1 || byte!='K') return 34;
    struct ucred ids;
    socklen_t size = sizeof(ids);
    if (getsockopt(peer,SOL_SOCKET,SO_PEERCRED,&ids,&size) || size != sizeof(ids) ||
        ids.pid != getpid() || ids.uid != getuid() || ids.gid != getgid()) return 60;
    pid_t parent = getpid();
    pid_t connector = fork();
    if (connector < 0) return 61;
    if (!connector) {
        int sock = socket(AF_UNIX,SOCK_STREAM,0);
        if (connect(sock,(void *)&addr,sizeof(addr))) _exit(62);
        if (getsockopt(sock,SOL_SOCKET,SO_PEERCRED,&ids,&size) || ids.pid != parent ||
            ids.uid != getuid() || ids.gid != getgid()) _exit(63);
        // Darwin only supplies the peer token while the stream is live.
        // Hold it through accept, then test the captured identity after EOF.
        if (read(sock,&byte,1)!=1 || byte!='A') _exit(72);
        _exit(0);
    }
    int accepted = accept4(server,NULL,NULL,SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (accepted < 0 || !(fcntl(accepted,F_GETFL)&O_NONBLOCK)) return 64;
    if (write(accepted,"A",1)!=1) return 73;
    if (waitpid(connector,&st,0)!=connector || st) return 66;
    if (read(accepted,&byte,1)!=0) return 74;
    if (getsockopt(accepted,SOL_SOCKET,SO_PEERCRED,&ids,&size) || ids.pid != connector ||
        ids.uid != getuid() || ids.gid != getgid()) return 65;
    close(accepted);
    fd_set reads,writes;
    struct timespec limit = {0,2000000};
    FD_ZERO(&reads); FD_SET(client,&reads);
    if (pselect(client+1,&reads,NULL,NULL,&limit,NULL) != 0 || FD_ISSET(client,&reads)) return 67;
    int high = fcntl(client,F_DUPFD,75);
    if (high<75 || high>=FD_SETSIZE || write(peer,"B",1)!=1) return 68;
    FD_ZERO(&writes); FD_SET(high,&writes); FD_SET(high,&reads); FD_SET(peer,&reads);
    if (pselect(high+1,&reads,&writes,NULL,&limit,NULL)!=2 || !FD_ISSET(high,&writes) ||
        !FD_ISSET(high,&reads) || FD_ISSET(peer,&reads)) return 69;
    if (read(high,&byte,1)!=1 || byte!='B' || shutdown(peer,SHUT_WR)) return 70;
    if (pselect(high+1,&reads,NULL,NULL,&limit,NULL)!=1 || read(high,&byte,1)!=0) return 71;
    close(high);
    if (pselect(high+1,&reads,NULL,NULL,&limit,NULL)!=-1 || errno!=EBADF) return 72;
    if (unlink(addr.sun_path)) return 35;
    puts("PASS user namespace and local IPC");
    return 0;
}
