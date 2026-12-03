#define _GNU_SOURCE
#include <errno.h>
#include "slices.h"

#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

int32_t knix_host_close(int32_t fd) {
#if defined(_WIN32)
    return _close(fd) < 0 ? -errno : 0;
#else
    return close(fd) < 0 ? -errno : 0;
#endif
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
#include <fcntl.h>
#include <sys/mman.h>

int32_t knix_linux_memfd(struct knix_bytes name) {
    int fd = memfd_create((const char *)name.data, MFD_CLOEXEC | MFD_ALLOW_SEALING);
    return fd < 0 ? -errno : fd;
}

int32_t knix_linux_add_seals(int32_t fd, int32_t seals) {
    return fcntl(fd, F_ADD_SEALS, seals) < 0 ? -errno : 0;
}

int32_t knix_linux_get_seals(int32_t fd) {
    int seals = fcntl(fd, F_GET_SEALS);
    return seals < 0 ? -errno : seals;
}

int64_t knix_linux_write(int32_t fd, struct knix_bytes data) {
    ssize_t count = write(fd, data.data, (size_t)data.len);
    return count < 0 ? -errno : count;
}
#else
int32_t knix_linux_memfd(struct knix_bytes name) {
    (void)name;
    return -ENOSYS;
}

int32_t knix_linux_add_seals(int32_t fd, int32_t seals) {
    (void)fd; (void)seals;
    return -ENOSYS;
}

int64_t knix_linux_write(int32_t fd, struct knix_bytes data) {
    (void)fd; (void)data;
    return -ENOSYS;
}
#endif
