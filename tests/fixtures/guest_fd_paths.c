// A browser process can keep a profile file open across another process's
// atomic publication. The link name must follow the open inode.
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { perror(#expr); return __LINE__; } } while (0)

static int matches(int fd, const char *expected) {
    char link[64], target[256];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, target, sizeof(target));
    return n == (ssize_t)strlen(expected) && !memcmp(target, expected, n);
}

static int publish(int replace) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (!pid) {
        if (replace) _exit(rename("/work/draft", "/work/current") != 0);
        if (rename("/work/draft", "/work/current") != 0) _exit(1);
        int fresh = open("/work/draft", O_WRONLY | O_CREAT | O_EXCL, 0600);
        _exit(fresh < 0 || write(fresh, "new", 3) != 3 || close(fresh) != 0);
    }
    int status;
    return waitpid(pid, &status, 0) == pid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int main(void) {
    int fd = open("/work/draft", O_RDWR | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0 && write(fd, "old", 3) == 3);
    CHECK(publish(0) == 0);
    CHECK(matches(fd, "/work/current"));
    CHECK(publish(1) == 0);
    CHECK(matches(fd, "/work/current (deleted)"));
    char buf[3];
    CHECK(pread(fd, buf, 3, 0) == 3 && !memcmp(buf, "old", 3));
    CHECK(close(fd) == 0);
    fd = open("/work/current", O_RDONLY);
    CHECK(fd >= 0 && read(fd, buf, 3) == 3 && !memcmp(buf, "new", 3));
    CHECK(unlink("/work/current") == 0);
    CHECK(matches(fd, "/work/current (deleted)"));
    int copy = dup(fd);
    CHECK(copy >= 0 && close(fd) == 0 && matches(copy, "/work/current (deleted)"));
    CHECK(close(copy) == 0);
    return 0;
}
