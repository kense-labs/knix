#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int check_listing(const char *path, ino_t directory_inode, ino_t file_inode, ino_t child_inode) {
    DIR *dir = opendir(path);
    if (!dir) return 0;
    int seen = 0;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir)) != NULL) {
        int bit = 0;
        if (strcmp(entry->d_name, ".") == 0 && entry->d_type == DT_DIR && entry->d_ino == directory_inode) bit = 1;
        if (strcmp(entry->d_name, "..") == 0 && entry->d_type == DT_DIR) bit = 2;
        if (strcmp(entry->d_name, "top") == 0 && entry->d_type == DT_REG && entry->d_ino == file_inode) bit = 4;
        if (strcmp(entry->d_name, "sub") == 0 && entry->d_type == DT_DIR && entry->d_ino == child_inode) bit = 8;
        if (bit == 0 || (seen & bit) != 0) break;
        seen |= bit;
    }
    int complete = entry == NULL && errno == 0;
    return closedir(dir) == 0 && complete && seen == 15;
}

static int check_cursor(int fd, int guest) {
    unsigned char record[24];
    const long record_bytes = sizeof(record);
    unsigned char expected[2][sizeof(record)] = {{0}};
    // Each filesystem defines its own record order. Use a separately opened descriptor as the baseline.
    int baseline = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (baseline < 0) return 0;
    long initial = syscall(SYS_getdents64, baseline, expected[0], sizeof(record));
    long following = syscall(SYS_getdents64, baseline, expected[1], sizeof(record));
    if (close(baseline) != 0 || initial != record_bytes || following != record_bytes) return 0;
    if (guest && (memcmp(expected[0] + 19, ".", 2) != 0 || memcmp(expected[1] + 19, "..", 3) != 0)) return 0;
    if (syscall(SYS_getdents64, fd, record, 1) != -1 || errno != EINVAL) return 0;
    if (syscall(SYS_getdents64, fd, NULL, sizeof(record)) != -1 || errno != EFAULT) return 0;
    const size_t page = 4096;
    unsigned char *pages = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED || mprotect(pages + page, page, PROT_NONE) != 0) return 0;
    unsigned char *at = pages + page - sizeof(record);
    long first = syscall(SYS_getdents64, fd, at, 2 * sizeof(record));
    memcpy(record, at, sizeof(record));
    if (munmap(pages, 2 * page) != 0 || first != record_bytes ||
        strncmp((const char *)record + 19, (const char *)expected[0] + 19, sizeof(record) - 19) != 0) return 0;
    int64_t cookie;
    memcpy(&cookie, record + 8, sizeof(cookie));
    int copy = dup(fd);
    if (copy < 0 || lseek(copy, 0, SEEK_CUR) != cookie) return 0;
    long second = syscall(SYS_getdents64, copy, record, sizeof(record));
    if (second != record_bytes ||
        strncmp((const char *)record + 19, (const char *)expected[1] + 19, sizeof(record) - 19) != 0) return 0;
    memcpy(&cookie, record + 8, sizeof(cookie));
    return lseek(fd, 0, SEEK_CUR) == cookie && lseek(copy, 0, SEEK_SET) == 0 &&
           lseek(fd, 0, SEEK_CUR) == 0 && close(copy) == 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 90;
    const char *path = argv[1];
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    struct stat info, top, sub, alias;
    if (dir < 0 || fstat(dir, &info) != 0 || !S_ISDIR(info.st_mode)) return 91;
    if (fstatat(dir, "top", &top, 0) != 0 || !S_ISREG(top.st_mode) ||
        fstatat(dir, "sub/", &sub, 0) != 0 || !S_ISDIR(sub.st_mode)) return 92;

    int child = openat(dir, "./sub//", O_DIRECTORY | O_RDONLY);
    if (child < 0 || fstatat(child, "..", &alias, 0) != 0 || alias.st_ino != info.st_ino ||
        fstatat(child, "", &alias, AT_EMPTY_PATH) != 0 || alias.st_ino != sub.st_ino) return 93;
    int file = openat(child, "../top", O_RDONLY);
    char first;
    if (file < 0 || read(file, &first, 1) != 1 || first != 'a' ||
        fstat(file, &alias) != 0 || alias.st_ino != top.st_ino) return 94;
    int item = openat(child, "two", O_RDONLY);
    if (item < 0 || read(item, &first, 1) != 1 || first != 'a' || close(item) != 0) return 95;

    if (openat(file, "one", O_RDONLY) != -1 || errno != ENOTDIR ||
        openat(dir, "top", O_RDONLY | O_DIRECTORY) != -1 || errno != ENOTDIR ||
        openat(dir, "top/", O_RDONLY) != -1 || errno != ENOTDIR ||
        openat(dir, "missing/../top", O_RDONLY) != -1 || errno != ENOENT ||
        read(dir, &first, 1) != -1 || errno != EISDIR ||
        syscall(SYS_getdents64, file, &first, 1) != -1 || errno != ENOTDIR) return 96;
    if (!check_cursor(dir, argc > 2)) return 97;
    if (!check_listing(path, info.st_ino, top.st_ino, sub.st_ino)) return 98;
    if (argc > 2 && (openat(child, "../../proc/self/status", O_RDONLY) != -1 || errno != ENOENT ||
                     openat(dir, "top", O_WRONLY) != -1 || errno != EROFS)) return 99;
    if (close(child) != 0 || close(file) != 0 || close(dir) != 0) return 100;
    const char message[] = "guest directory snapshots passed\n";
    return write(1, message, sizeof(message) - 1) == sizeof(message) - 1 ? 42 : 101;
}
