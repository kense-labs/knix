#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* A runtime file must give the same data with or without a launch snapshot,
   including when dup switches a read to the shared-offset path. */
static int check(const char *path, int duplicate, int pid, int parent,
                 unsigned uid, unsigned gid, int changed) {
    char data[512] = {0}, expected[256];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 1;
    int second = duplicate ? dup(fd) : fd;
    if (second < 0 || read(fd, data, 6) != 6) return 2;
    ssize_t n = read(second, data + 6, sizeof(data) - 7);
    if (n <= 0 || read(fd, data, 1) != 0) return 3;
    if (duplicate) close(second);
    close(fd);
    int length = snprintf(expected, sizeof(expected),
             "Name:\tkrun-job\nState:\tR (running)\nPid:\t%d\nPPid:\t%d\n"
             "Uid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n"
             "VmSize:\t4096 kB\nVmRSS:\t2048 kB\nNoNewPrivs:\t1\nSeccomp:\t2\nCapEff:\t0000000000000000\n",
             pid, parent, uid, changed ? 2002 : uid, changed ? 2003 : uid,
             changed ? 2002 : uid, gid, changed ? 3002 : gid,
             changed ? 3003 : gid, changed ? 3002 : gid);
    if (length != 6 + n || strcmp(data, expected)) {
        fprintf(stderr, "%s expected [%s], read [%s]\n", path, expected, data);
        return 4;
    }
    return 0;
}

int main(void) {
    unsigned uid = getuid(), gid = getgid();
    int pid = getpid(), ppid = getppid();
    for (int d = 0; d <= 1; ++d) {
        if (check("/proc/self/status", d, pid, ppid, uid, gid, 0)) return 10 + d;
        if (check("/proc/1/status", d, 1, 0, uid, gid, 0)) return 12 + d;
    }
    if (uid == 0) {
        int child = fork();
        if (child < 0) return 20;
        if (!child) {
            if (setresgid(gid, 3002, 3003) || setresuid(uid, 2002, 2003)) _exit(21);
            if (check("/proc/self/status", 0, getpid(), pid, uid, gid, 1)) _exit(22);
            if (check("/proc/1/status", 0, 1, 0, uid, gid, 0)) _exit(23);
            _exit(0);
        }
        int status = 0;
        if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 24;
        if (WEXITSTATUS(status)) return WEXITSTATUS(status);
        if (check("/proc/self/status", 0, pid, ppid, uid, gid, 0)) return 25;
    }
    return 0;
}
